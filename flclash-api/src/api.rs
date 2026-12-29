//! HTTP handlers implementing the /flclash/api contract. Degradation rule:
//! reads never fail while the core is stopped (they fall back to file-backed
//! values or empty sets with 200), only core-dependent writes return a clear
//! 503 "内核未运行" message — no raw dial errors ever reach the UI.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Json;
use futures_util::stream::{self, StreamExt};
use serde_json::{json, Value};

use crate::config::{file_config, save_config};
use crate::ctrl::{core_reachable, ctrl_json, ctrl_req, CtrlReply};
use crate::profiles;
use crate::state::{core_pid, core_uptime, local_ipv4, rss_bytes, AppState};

/// 手动切换 selector 前留给在途 DNS 查询的排空时长。
///
/// 境外上游（sing-box 配置里的 `dns-foreign-*`）的 detour 指向用户可切换的
/// selector。切换该组时 sing-box 会重建旧出站，尚未完成的 DoH 查询被强制
/// 关闭，内核会记一条 `dns: exchange failed ... use of closed network
/// connection` 瞬时 ERROR。切换前短暂等待让在途查询自然收敛，再执行
/// PUT，避免这类与节点质量无关的误报。取值覆盖典型 DoH 往返（< 300ms），
/// 同时把切换延迟控制在半秒内。
const DNS_SWITCH_DRAIN_MS: u64 = 400;

fn dns_switch_drain() -> Duration {
    Duration::from_millis(DNS_SWITCH_DRAIN_MS)
}

/// Controller request wrappers bound to the app state (timeout defaults).
async fn req(st: &AppState, method: &str, path: &str) -> Result<CtrlReply, String> {
    ctrl_req(
        &st.controller,
        st.secret.as_deref(),
        method,
        path,
        None,
        Duration::from_secs(10),
    )
    .await
}

async fn req_body(
    st: &AppState,
    method: &str,
    path: &str,
    body: &str,
) -> Result<CtrlReply, String> {
    ctrl_req(
        &st.controller,
        st.secret.as_deref(),
        method,
        path,
        Some(body),
        Duration::from_secs(20),
    )
    .await
}

// ------------------------------------------------------------- reply helpers

fn ok_json(value: Value) -> Response {
    (
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        axum::Json(value),
    )
        .into_response()
}

fn ok_raw(body: Vec<u8>) -> Response {
    (
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        (
            [(
                axum::http::header::CONTENT_TYPE,
                "application/json; charset=utf-8",
            )],
            String::from_utf8_lossy(&body).into_owned(),
        ),
    )
        .into_response()
}

fn fail_json(status: StatusCode, err: &str) -> Response {
    // 与 task.error 共用同一套脱敏，避免订阅 token 顺着 HTTP 错误回显。
    (
        status,
        axum::Json(json!({"error": crate::ctrl::redact_error(err)})),
    )
        .into_response()
}

fn bad_gateway(err: &str) -> Response {
    fail_json(StatusCode::BAD_GATEWAY, err)
}

fn core_down() -> Response {
    fail_json(
        StatusCode::SERVICE_UNAVAILABLE,
        "内核未运行，请先在 LuCI 或状态页启动 FlClash",
    )
}

/// 202 for operations that continue after the HTTP response.
fn accepted(task_id: String) -> Response {
    (
        StatusCode::ACCEPTED,
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        axum::Json(json!({"ok": true, "accepted": true, "taskId": task_id})),
    )
        .into_response()
}

async fn body_json(body: &Bytes) -> Result<Value, Response> {
    serde_json::from_slice::<Value>(body)
        .map_err(|e| fail_json(StatusCode::BAD_REQUEST, &e.to_string()))
}

// ------------------------------------------------------- controller payloads

fn proxy_delay(proxy: &Value) -> i64 {
    proxy
        .get("history")
        .and_then(|v| v.as_array())
        .and_then(|h| h.last())
        .and_then(|h| h.get("delay"))
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
}

/// True when the controller reports a group the user can switch manually.
pub(crate) fn is_selector(kind: &str) -> bool {
    kind == "selector"
}

/// mihomo's built-in `GLOBAL` selector contains *every* proxy and group, so it
/// is always first in `/proxies`. It is only meaningful in `mode: global`; in
/// rule/direct mode switching it changes nothing, yet it used to win the
/// "primary group" election and made manual switching look broken.
fn is_global_group(name: &str) -> bool {
    name == "GLOBAL"
}

/// Airport subscriptions often inject fake "nodes" that only carry account
/// text (remaining traffic, expiry). They are real shadowsocks entries to the
/// controller, so clicking one switches routing to a dead server — which looks
/// exactly like "manual switching is broken" (the page loses connectivity).
fn is_placeholder_node(name: &str) -> bool {
    const PREFIXES: [&str; 9] = [
        "剩余流量",
        "过期时间",
        "套餐",
        "到期时间",
        "距离下次",
        "流量重置",
        "官网",
        "订阅",
        "客服",
    ];
    PREFIXES.iter().any(|prefix| name.starts_with(prefix))
}

fn proxy_tested(proxy: &Value) -> bool {
    proxy
        .get("history")
        .and_then(|v| v.as_array())
        .map(|h| !h.is_empty())
        .unwrap_or(false)
}

fn proxy_type(proxy: &Value) -> String {
    proxy
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase()
}

/// Classify a node's server address by family. Node domains are kept intact
/// and resolved by sing-box at dial time, so the controller usually reports a
/// hostname; an `ipv6-prefer` node that dials an IPv6 address still surfaces a
/// bare IPv6 literal. Knowing the family lets the UI explain a timeout as
/// "本机 IPv6 出口不可达" instead of a generic node failure.
/// No DNS/network access here — pure string inspection for the payload.
pub(crate) fn server_family(server: &str) -> &'static str {
    let host = server_host(server);
    if host.is_empty() {
        return "none";
    }
    // A bracketed host is always an IPv6 literal (controller form `[::1]:p`).
    if server.trim().starts_with('[') || host.contains(':') {
        return "ipv6";
    }
    if host.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return "ipv4";
    }
    "domain"
}

/// Host portion only: strips an optional `[...]:port` wrapper, or a single
/// `:port` suffix after an IPv4/domain host. Multiple colons mean an unbracketed
/// IPv6 literal and are kept intact. Never exposes credentials — controller
/// server fields carry no userinfo.
fn server_host(server: &str) -> String {
    let s = server.trim();
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
        return s.to_string();
    }
    // Strip a trailing :port only when there is exactly one colon; a bare
    // IPv6 literal like 2001:db8::1 has several and must stay whole.
    let colons = s.matches(':').count();
    if colons == 1 {
        if let Some(idx) = s.find(':') {
            if s[idx + 1..].chars().all(|c| c.is_ascii_digit()) {
                return s[..idx].to_string();
            }
        }
    }
    s.to_string()
}

/// GET /proxies map → {groups, nodes}.
///
/// Parsing rules (shared by REST, the WebSocket snapshot and the selector):
/// * groups keep the controller's order (no alphabetical re-sort), because
///   subscriptions define a meaningful order (节点选择 → 自动选择 → …);
/// * nodes keep first-seen order and carry *all* groups they belong to;
/// * `group` is the group a manual click should target: the first *selector*
///   group that contains the node (falls back to the first group otherwise);
/// * `selectable` tells the UI whether any manual switch is possible;
/// * `tested` distinguishes "never measured" from "measured timeout".
pub async fn proxies_payload(st: &AppState) -> Result<Value, String> {
    let data = match ctrl_json(st, "GET", "/proxies", None, Duration::from_secs(10)).await {
        Ok(data) => data,
        Err(err) => {
            // A stopped/restarting core has no controller map, but the active
            // config still names every group and node. Return that offline
            // view so the pickers can stage a choice instead of collapsing to
            // "no selectable group" / "no node in this group".
            if let Some(mut payload) = offline_proxies_payload(st) {
                payload["offline"] = json!(true);
                payload["running"] = json!(false);
                return Ok(payload);
            }
            return Err(err);
        }
    };
    let proxies = data
        .get("proxies")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "bad proxies payload".to_string())?;
    let mut payload = build_proxies(proxies);
    // GLOBAL is only a routing selector in global mode; the UI uses this to
    // decide whether to offer that tab at all.
    payload["mode"] = json!(uci_value("flclash.main.mode"));
    Ok(payload)
}

/// UCI read that bypasses the cached `uci_value`: pending selections change
/// from the API itself, and a stale cache would make the UI report the old
/// pre-selection until the next service restart.
fn uci_read_now(key: &str) -> String {
    std::process::Command::new("uci")
        .args(["-q", "get", key])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn pending_selection() -> Option<(String, String)> {
    let group = uci_read_now("flclash.main.pending_group");
    let name = uci_read_now("flclash.main.pending_node");
    if group.is_empty() || name.is_empty() {
        None
    } else {
        Some((group, name))
    }
}

async fn save_pending_selection(group: &str, name: &str) -> Result<(), String> {
    for (key, value) in [
        ("flclash.main.pending_group", group),
        ("flclash.main.pending_node", name),
    ] {
        let out = crate::ctrl::run_command_timeout(
            "uci",
            &["set", &format!("{key}={value}")],
            Duration::from_secs(5),
        )
        .await
        .map_err(|e| format!("保存预选节点失败: {e}"))?;
        if !out.status.success() {
            return Err(format!("保存预选节点失败: uci set {key}"));
        }
    }
    let out =
        crate::ctrl::run_command_timeout("uci", &["commit", "flclash"], Duration::from_secs(5))
            .await
            .map_err(|e| format!("保存预选节点失败: {e}"))?;
    if !out.status.success() {
        return Err("保存预选节点失败: uci commit".into());
    }
    Ok(())
}

/// Drop a staged node selection that no longer belongs to the active
/// subscription. A subscription switch replaces every policy-group and node
/// name, so a pending pick saved under the old profile can never be applied —
/// keeping it only produces "策略组不存在" errors on every core start.
/// Deleting the options (instead of setting empty strings) restores the
/// "no pending selection" state that `pending_selection()` expects.
async fn clear_pending_selection() -> Result<(), String> {
    for key in ["flclash.main.pending_group", "flclash.main.pending_node"] {
        let out = crate::ctrl::run_command_timeout(
            "uci",
            &["-q", "delete", key],
            Duration::from_secs(5),
        )
        .await
        .map_err(|e| format!("清除失效预选节点失败: {e}"))?;
        if !out.status.success() {
            return Err(format!("清除失效预选节点失败: uci delete {key}"));
        }
    }
    let out =
        crate::ctrl::run_command_timeout("uci", &["commit", "flclash"], Duration::from_secs(5))
            .await
            .map_err(|e| format!("清除失效预选节点失败: {e}"))?;
    if !out.status.success() {
        return Err("清除失效预选节点失败: uci commit".into());
    }
    Ok(())
}

/// True when the error means the staged group/node is absent from the current
/// core — i.e. the subscription was switched after the selection was saved.
/// Network/controller failures must NOT be treated this way, otherwise a
/// transient unreachable core would silently discard the user's pick.
fn is_stale_pending_error(err: &str) -> bool {
    err.contains("不存在或内核已重载配置")
        || err.contains("不属于策略组")
        || err.contains("无法手动切换")
}

/// Groups/nodes parsed from the active `config.yaml` while the core is down.
/// Shape matches the live `/proxies` payload, with `now` taken from the saved
/// pending choice so the picker can show what will apply on the next start.
fn offline_proxies_payload(st: &AppState) -> Option<Value> {
    let raw = std::fs::read_to_string(st.config_path()).ok()?;
    let doc: serde_yaml::Value = serde_yaml::from_str(&raw).ok()?;
    let group_seq = doc.get("proxy-groups")?.as_sequence()?;
    let node_seq = doc.get("proxies").and_then(|v| v.as_sequence());
    let pending = pending_selection();
    let mut group_names: Vec<String> = Vec::new();
    let mut groups: Vec<Value> = Vec::new();

    for item in group_seq {
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if name.is_empty() {
            continue;
        }
        group_names.push(name.to_string());
        let kind = item
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_lowercase();
        let members: Vec<String> = item
            .get("proxies")
            .and_then(|v| v.as_sequence())
            .map(|list| {
                list.iter()
                    .filter_map(|v| v.as_str())
                    .filter(|v| !v.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let now = pending
            .as_ref()
            .filter(|(g, _)| g == name)
            .map(|(_, n)| n.clone())
            .unwrap_or_default();
        groups.push(json!({
            "name": name,
            "type": item.get("type").and_then(|v| v.as_str()).unwrap_or(""),
            "selectable": matches!(kind.as_str(), "select" | "selector"),
            "now": now,
            "count": members.len(),
            "nodes": members,
        }));
    }

    let mut nodes: Vec<Value> = Vec::new();
    if let Some(list) = node_seq {
        for item in list {
            let name = item
                .get("name")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim();
            if name.is_empty() || group_names.iter().any(|g| g == name) || is_placeholder_node(name)
            {
                continue;
            }
            let groups_of: Vec<String> = groups
                .iter()
                .filter(|g| {
                    g.get("nodes")
                        .and_then(|v| v.as_array())
                        .map(|list| list.iter().any(|m| m.as_str() == Some(name)))
                        .unwrap_or(false)
                })
                .filter_map(|g| g.get("name").and_then(|v| v.as_str()).map(str::to_string))
                .collect();
            // Ungrouped nodes are still selectable: group membership is not a
            // precondition for picking a node directly.
            let first = groups_of
                .iter()
                .find(|g| {
                    groups
                        .iter()
                        .find(|item| item.get("name").and_then(|v| v.as_str()) == Some(g.as_str()))
                        .and_then(|item| item.get("selectable"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                })
                .or_else(|| groups_of.first())
                .cloned()
                .unwrap_or_default();
            let server = item
                .get("server")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            nodes.push(json!({
                "name": name,
                "type": item.get("type").and_then(|v| v.as_str()).unwrap_or(""),
                "group": first,
                "groups": groups_of,
                "delay": 0,
                "tested": false,
                "serverFamily": server_family(&server),
                "serverHost": server_host(&server),
                "isGroup": false,
                "selectable": true,
            }));
        }
    }

    Some(json!({
        "groups": groups,
        "nodes": nodes,
        "mode": uci_value("flclash.main.mode"),
        "pending": pending.map(|(group, name)| json!({"group": group, "name": name})),
    }))
}

/// Validate a staged selection against the offline payload, resolving an auto
/// group to the first selector that contains the node (same contract as live).
fn offline_selector(payload: &Value, group: &str, name: &str) -> Result<(String, bool), String> {
    let groups = payload
        .get("groups")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    if !group.is_empty() {
        if let Some(entry) = groups
            .iter()
            .find(|g| g.get("name").and_then(|v| v.as_str()) == Some(group))
        {
            let has_member = entry
                .get("nodes")
                .and_then(|v| v.as_array())
                .map(|list| list.iter().any(|m| m.as_str() == Some(name)))
                .unwrap_or(false);
            if has_member
                && entry
                    .get("selectable")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            {
                return Ok((group.to_string(), false));
            }
        }
    }
    // Group omitted, stale or auto: find any selector containing the node.
    for item in &groups {
        if item.get("name").and_then(|v| v.as_str()) == Some("GLOBAL") {
            continue;
        }
        if !item
            .get("selectable")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            continue;
        }
        if item
            .get("nodes")
            .and_then(|v| v.as_array())
            .map(|list| list.iter().any(|m| m.as_str() == Some(name)))
            .unwrap_or(false)
        {
            if let Some(target) = item.get("name").and_then(|v| v.as_str()) {
                return Ok((target.to_string(), true));
            }
        }
    }
    Err(format!("节点「{}」不存在或内核已重载配置", name))
}

/// Applies a previously staged node once the controller is reachable. Shared
/// by explicit service starts and profile reloads; serialised so a status
/// transition and a service action cannot both PUT the same selector.
pub async fn apply_pending_selection(st: &AppState) -> Result<Option<Value>, String> {
    static APPLY_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    let lock = APPLY_LOCK.get_or_init(|| tokio::sync::Mutex::new(()));
    let _guard = lock.lock().await;
    let Some((group, name)) = pending_selection() else {
        return Ok(None);
    };
    let data = ctrl_json(st, "GET", "/proxies", None, Duration::from_secs(5)).await?;
    let proxies = data
        .get("proxies")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "controller returned an unexpected /proxies payload".to_string())?;
    let (target, fallback) = match resolve_selector(proxies, &group, &name) {
        Ok(resolved) => resolved,
        Err(err) if is_stale_pending_error(&err) => {
            // The saved selection refers to a policy group/node from a previous
            // subscription. It can never match the active core, so drop it once
            // instead of replaying the same error on every start/reload.
            eprintln!("flclash: 订阅已切换，清除失效的预选节点「{group} / {name}」: {err}");
            if let Err(clear_err) = clear_pending_selection().await {
                eprintln!("flclash: {clear_err}");
            }
            return Ok(None);
        }
        Err(err) => return Err(err),
    };
    let path = format!("/proxies/{}", urlencode(&target));
    let reply = req_body(st, "PUT", &path, &json!({"name": name}).to_string())
        .await
        .map_err(|e| format!("应用预选节点失败: {e}"))?;
    if reply.status >= 400 {
        return Err(format!(
            "应用预选节点失败: controller {}",
            String::from_utf8_lossy(&reply.body).trim()
        ));
    }
    if let Ok(confirmed) = ctrl_json(
        st,
        "GET",
        &format!("/proxies/{}", urlencode(&target)),
        None,
        Duration::from_secs(3),
    )
    .await
    {
        let now = confirmed.get("now").and_then(|v| v.as_str()).unwrap_or("");
        if now != name {
            return Err(format!(
                "预选节点未生效：策略组「{}」当前为「{}」",
                target, now
            ));
        }
    }
    // Keep the saved choice: a selector is reset to the subscription's
    // default (usually the auto group) whenever mihomo reloads its config.
    // Re-applying it on every start is what makes a manual pick survive
    // "Save & Apply" and a service restart.
    st.bus.publish(
        "proxies",
        "proxy.select",
        json!({"group": target, "requestedGroup": group, "name": name, "autoFallback": fallback, "pending": false}),
    );
    Ok(Some(json!({"group": target, "name": name})))
}

/// Pure part of the proxy parser (unit-testable without a controller).
/// Pure part of the proxy parser (unit-testable without a controller).
pub(crate) fn build_proxies(proxies: &serde_json::Map<String, Value>) -> Value {
    let empty = Vec::new();
    let mut groups: Vec<Value> = Vec::new();
    let mut group_names: Vec<String> = Vec::new();
    let mut group_selectable: Vec<bool> = Vec::new();
    let mut member_names: Vec<Vec<String>> = Vec::new();

    for (name, proxy) in proxies {
        let all = proxy
            .get("all")
            .and_then(|v| v.as_array())
            .unwrap_or(&empty);
        if all.is_empty() {
            continue;
        }
        let kind = proxy_type(proxy);
        let selectable = is_selector(&kind);
        // Account-info pseudo entries are not selectable servers; keep them
        // out of the grid and out of the group's node count.
        let members: Vec<String> = all
            .iter()
            .filter_map(|m| m.as_str().map(|s| s.to_string()))
            .filter(|member| !is_placeholder_node(member))
            .collect();
        groups.push(json!({
            "name": name,
            "type": kind,
            "now": proxy.get("now").and_then(|v| v.as_str()).unwrap_or(""),
            "count": members.len(),
            "selectable": selectable,
        }));
        group_names.push(name.clone());
        group_selectable.push(selectable);
        member_names.push(members);
    }

    let mut nodes: Vec<Value> = Vec::new();
    let mut node_index: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for (gi, name) in group_names.iter().enumerate() {
        for member in &member_names[gi] {
            let Some(item) = proxies.get(member) else {
                // Provider node currently unavailable: skip it rather than
                // showing a card that cannot be selected or tested.
                continue;
            };
            if let Some(&idx) = node_index.get(member.as_str()) {
                let node = &mut nodes[idx];
                if let Some(list) = node.get_mut("groups").and_then(|v| v.as_array_mut()) {
                    if !list.iter().any(|g| g.as_str() == Some(name.as_str())) {
                        list.push(Value::String(name.clone()));
                    }
                }
                // Prefer a real routing selector as the click target. GLOBAL is
                // kept in `groups` (the global-mode tab needs it) but never
                // becomes the default group.
                if group_selectable[gi] && !is_global_group(name) {
                    let current = node["group"].as_str().unwrap_or("");
                    if current.is_empty() || is_global_group(current) {
                        node["selectable"] = json!(true);
                        node["group"] = json!(name);
                    }
                }
                continue;
            }
            node_index.insert(member.clone(), nodes.len());
            let server = item
                .get("server")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            nodes.push(json!({
                "name": member,
                "type": proxy_type(item),
                "delay": proxy_delay(item),
                "tested": proxy_tested(item),
                // Address-family hints for diagnosing "all nodes timeout":
                // an ipv6-prefer node that resolves to an unreachable IPv6
                // address is the field case this fixes.
                "serverFamily": server_family(&server),
                "serverHost": server_host(&server),
                // Empty lets the UI fall back to `groups[0]` (which may be
                // GLOBAL for nodes that only live there).
                "group": if group_selectable[gi] && !is_global_group(name) { name.clone() } else { String::new() },
                "groups": [name],
                "selectable": group_selectable[gi],
                // A node that is itself a group (自动选择 inside 节点选择):
                // the UI renders it as a group shortcut, not as a server.
                "isGroup": item.get("all").is_some(),
                "provider": item.get("provider").and_then(|v| v.as_str()),
            }));
        }
    }

    // Nodes that no policy group references still belong to the node list:
    // picking a node must not depend on group membership.
    for (name, item) in proxies {
        if node_index.contains_key(name.as_str()) || is_placeholder_node(name) {
            continue;
        }
        let kind = proxy_type(item);
        if item.get("all").is_some()
            || matches!(
                kind.as_str(),
                "selector" | "urltest" | "fallback" | "loadbalance" | "load-balance"
                    | "relay" | "direct" | "reject" | "rejectdrop" | "reject-drop"
                    | "compatible" | "pass"
            )
        {
            continue;
        }
        let server = item.get("server").and_then(|v| v.as_str()).unwrap_or("");
        node_index.insert(name.clone(), nodes.len());
        nodes.push(json!({
            "name": name,
            "type": kind,
            "delay": proxy_delay(item),
            "tested": proxy_tested(item),
            "serverFamily": server_family(&server),
            "serverHost": server_host(&server),
            "group": "",
            "groups": [],
            "selectable": true,
            "isGroup": false,
            "provider": item.get("provider").and_then(|v| v.as_str()),
        }));
    }

    json!({
        "groups": groups,
        "nodes": nodes,
    })
}

/// Validates a proxy selection and resolves the selector group that should
/// actually receive it. Shared by the REST handler and the tests.
///
/// Returns `(group_to_put, fallback_used)` or a user-facing error.
pub(crate) fn resolve_selector(
    proxies: &serde_json::Map<String, Value>,
    group: &str,
    name: &str,
) -> Result<(String, bool), String> {
    // Exact match when the caller names a selector that actually contains the node.
    if !group.is_empty() {
        if let Some(entry) = proxies.get(group) {
            let has_member = entry
                .get("all")
                .and_then(|v| v.as_array())
                .map(|list| list.iter().any(|m| m.as_str() == Some(name)))
                .unwrap_or(false);
            if has_member && is_selector(&proxy_type(entry)) {
                return Ok((group.to_string(), false));
            }
        }
    }
    // Group omitted, stale (left over from another subscription) or an auto
    // group / non-member group: never block on the group name — resolve a
    // manual selector that contains `name` directly.
    let mut preferred: Vec<String> = Vec::new();
    let mut global: Option<String> = None;
    for (other, proxy) in proxies {
        let list = proxy.get("all").and_then(|v| v.as_array());
        let contains = list
            .map(|l| l.iter().any(|m| m.as_str() == Some(name)))
            .unwrap_or(false);
        if contains && is_selector(&proxy_type(proxy)) {
            if is_global_group(other) {
                if global.is_none() {
                    global = Some(other.clone());
                }
            } else {
                preferred.push(other.clone());
            }
        }
    }
    // Deterministic pick: prefer a main-selector-looking group over an
    // arbitrary service group when several contain the node.
    preferred.sort_by_key(|g| {
        let lower = g.to_lowercase();
        if lower.contains("节点选择") || lower.contains("proxy") || lower.contains("selector") {
            0
        } else {
            1
        }
    });
    if let Some(first) = preferred.into_iter().next() {
        return Ok((first, true));
    }
    if let Some(only_global) = global {
        return Ok((only_global, true));
    }
    if proxies.contains_key(name) {
        Err(format!(
            "节点「{}」所在策略组由内核自动选择，无法手动切换",
            name
        ))
    } else {
        Err(format!("节点「{}」不存在或内核已重载配置", name))
    }
}

/// days-from-civil for RFC3339 timestamps (inverse of Howard Hinnant's
/// civil_from_days) — enough to turn controller "start" into a duration.
fn rfc3339_to_unix(s: &str) -> Option<i64> {
    let (date, rest) = s.split_once('T')?;
    let mut date_parts = date.split('-');
    let y: i64 = date_parts.next()?.parse().ok()?;
    let m: i64 = date_parts.next()?.parse().ok()?;
    let d: i64 = date_parts.next()?.parse().ok()?;
    let mut time = rest.to_string();
    let mut offset_secs: i64 = 0;
    // strip fractional seconds
    if let Some(dot) = time.find('.') {
        let end = time[dot..]
            .find(|c: char| c == '+' || c == '-' || c == 'Z')
            .map(|i| dot + i)
            .unwrap_or(time.len());
        time = format!("{}{}", &time[..dot], &time[end..]);
    }
    if time.ends_with('Z') {
        time.pop();
    } else if let Some(idx) = time.rfind(['+', '-']) {
        let sign = if time.as_bytes()[idx] == b'+' { 1 } else { -1 };
        let off = &time[idx + 1..];
        let (oh, om) = match off.split_once(':') {
            Some((h, m)) => (h.parse::<i64>().unwrap_or(0), m.parse::<i64>().unwrap_or(0)),
            None => (off.parse::<i64>().unwrap_or(0), 0),
        };
        offset_secs = sign * (oh * 3600 + om * 60);
        time = time[..idx].to_string();
    }
    let mut time_parts = time.split(':');
    let hh: i64 = time_parts.next().unwrap_or("0").parse().ok()?;
    let mm: i64 = time_parts.next().unwrap_or("0").parse().ok()?;
    let ss: i64 = time_parts.next().unwrap_or("0").parse().ok()?;

    // days_from_civil
    let yy = if m <= 2 { y - 1 } else { y };
    let era = if yy >= 0 { yy } else { yy - 399 } / 400;
    let yoe = yy - era * 400;
    let mp = (m + 9) % 12;
    let dd = d - 1;
    let doy = (153 * mp + 2) / 5 + dd;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468;
    Some(days * 86400 + hh * 3600 + mm * 60 + ss - offset_secs)
}

/// Raw controller `/connections` payload (None when the core is down).
pub async fn connections_snapshot(st: &AppState) -> Option<Value> {
    ctrl_json(st, "GET", "/connections", None, Duration::from_secs(10))
        .await
        .ok()
}

/// Projects the controller payload into the list the UI renders. Split from
/// the fetch so one request feeds both the list and the totals sampler.
pub fn connections_from(data: &Value) -> Vec<Value> {
    let empty = Vec::new();
    let conns = data
        .get("connections")
        .and_then(|v| v.as_array())
        .unwrap_or(&empty);
    let now_unix = crate::state::now_secs();
    let now_nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0);

    conns
        .iter()
        .map(|c| {
            let start = c.get("start").and_then(|v| v.as_str()).unwrap_or("");
            let start_unix = rfc3339_to_unix(start).unwrap_or(now_unix);
            let start_nanos = match rfc3339_nanos(start) {
                Some(frac) => start_unix * 1_000_000_000 + frac,
                None => start_unix * 1_000_000_000,
            };
            let duration = ((now_nanos - start_nanos) as f64 / 1e9).max(0.0);
            let meta = c.get("metadata").cloned().unwrap_or(Value::Null);
            let host = meta
                .get("host")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .or_else(|| {
                    meta.get("destinationIP")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
                .unwrap_or_default();
            json!({
                "id": c.get("id").and_then(|v| v.as_str()).unwrap_or(""),
                "host": host,
                "port": meta.get("destinationPort").and_then(|v| v.as_str()).and_then(|v| v.parse::<i64>().ok()).unwrap_or(0),
                "rule": c.get("rule").and_then(|v| v.as_str()).unwrap_or(""),
                "chain": c.get("chains").and_then(|v| v.as_array()).and_then(|a| a.first()).and_then(|v| v.as_str()).unwrap_or(""),
                "up": c.get("upload").and_then(|v| v.as_i64()).unwrap_or(0),
                "down": c.get("download").and_then(|v| v.as_i64()).unwrap_or(0),
                "startTime": start_unix * 1000,
                "duration": duration,
                "source": meta.get("sourceIP").and_then(|v| v.as_str()).unwrap_or(""),
                "network": meta.get("network").and_then(|v| v.as_str()).unwrap_or(""),
                "process": meta.get("processPath").and_then(|v| v.as_str())
                    .map(|p| std::path::Path::new(p).file_name().and_then(|s| s.to_str()).unwrap_or("").to_string())
                    .unwrap_or_default(),
            })
        })
        .collect()
}

pub async fn connections_payload(st: &AppState) -> Value {
    match connections_snapshot(st).await {
        Some(data) => json!(connections_from(&data)),
        None => json!([]),
    }
}

fn rfc3339_nanos(s: &str) -> Option<i64> {
    let dot = s.find('.')?;
    let end = s[dot..]
        .find(|c: char| c == '+' || c == '-' || c == 'Z')
        .map(|i| dot + i)
        .unwrap_or(s.len());
    let frac = &s[dot + 1..end];
    if frac.is_empty() {
        return None;
    }
    let digits = frac.chars().take(9).collect::<String>();
    let mut value: i64 = digits.parse().ok()?;
    for _ in digits.len()..9 {
        value *= 10;
    }
    Some(value)
}

fn groups_summary_from(data: &Value) -> Value {
    let empty = Vec::new();
    let proxies = data.get("proxies").and_then(|v| v.as_object());
    let mut groups: Vec<Value> = Vec::new();
    let mut timeout = 0usize;
    if let Some(proxies) = proxies {
        for (name, proxy) in proxies {
            // GLOBAL duplicates every proxy/group and is not a routing group
            // outside mode:global; keep it out of the dashboard summary.
            if is_global_group(name) {
                continue;
            }
            let all = proxy
                .get("all")
                .and_then(|v| v.as_array())
                .unwrap_or(&empty);
            if all.is_empty() {
                continue;
            }
            let delay = proxy_delay(proxy);
            if delay == 0 {
                timeout += 1;
            }
            let count = all
                .iter()
                .filter(|m| {
                    m.as_str()
                        .map(|name| !is_placeholder_node(name))
                        .unwrap_or(false)
                })
                .count();
            groups.push(json!({
                "name": name,
                "type": proxy.get("type").and_then(|v| v.as_str()).unwrap_or("").to_lowercase(),
                "now": proxy.get("now").and_then(|v| v.as_str()).unwrap_or(""),
                "count": count,
            }));
        }
    }
    groups.sort_by_key(|g| {
        g.get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    });
    json!({"count": groups.len(), "timeout": timeout, "groups": groups})
}

// ------------------------------------------------------------------ handlers

fn proxy_state() -> String {
    std::fs::read_to_string("/tmp/flclash-proxy.state")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "off".into())
}

fn proxy_wish() -> bool {
    uci_value("flclash.proxy.enabled") == "1"
}

fn uci_value(key: &str) -> String {
    crate::config::uci_get_cached(key)
}

fn proxy_mode() -> String {
    let mode = uci_value("flclash.proxy.mode");
    if matches!(mode.as_str(), "off" | "redirect" | "tproxy" | "tun") {
        return mode;
    }
    if proxy_wish() {
        "tproxy".into()
    } else {
        "off".into()
    }
}

/// Proxy port scope shared by the nft and TUN renderers.
fn port_mode() -> String {
    match uci_value("flclash.proxy.port_mode").as_str() {
        "common" => "common".into(),
        "custom" => "custom".into(),
        _ => "all".into(),
    }
}

fn port_list() -> Vec<u16> {
    crate::config::uci_list("flclash.proxy.port_list")
        .iter()
        .filter_map(|value| value.trim().parse::<u16>().ok())
        .filter(|port| *port > 0)
        .collect()
}

fn ipv6_mode() -> String {
    let mode = uci_value("flclash.proxy.ipv6");
    if matches!(mode.as_str(), "proxy" | "off" | "direct") {
        return mode;
    }
    if uci_value("flclash.proxy.filter_aaaa") == "1" {
        "off".into()
    } else {
        "proxy".into()
    }
}

fn proxy_enabled() -> bool {
    matches!(proxy_state().as_str(), "on" | "tun")
}

/// The single status model used by `GET /status`, the WebSocket `status`
/// event and the `snapshot` payload. Everything else is derived from it.
pub async fn status_payload(st: &AppState) -> Value {
    let mut running = false;
    let mut version = String::new();
    // config.yaml can be megabytes (a big subscription). Keep the flash read
    // off the async workers; /status is rebuilt every two seconds.
    let config_path = st.config_path();
    let mut cfg = tokio::task::spawn_blocking(move || file_config(&config_path))
        .await
        .unwrap_or_default();
    let mut groups_summary = json!({"count": 0, "timeout": 0, "groups": []});
    let mut stats_conns = 0usize;

    // A single /version read does double duty: liveness and the version
    // string. The old core_reachable() preflight hit this exact endpoint a
    // second time on every two-second status sample.
    let ver = ctrl_req(
        &st.controller,
        st.secret.as_deref(),
        "GET",
        "/version",
        None,
        Duration::from_secs(5),
    )
    .await;
    if matches!(&ver, Ok(reply) if reply.status < 500) {
        running = true;
        // Two independent controller reads: run them concurrently. Sequentially
        // the worst case was 5+10s per status sample, and this runs every two
        // seconds; a slow /proxies stalled the whole dashboard behind it.
        // The connection count is not fetched here: the connections sampler is
        // its single producer, which removes one /connections request per tick.
        let (configs, proxies) = tokio::join!(
            ctrl_json(st, "GET", "/configs", None, Duration::from_secs(5)),
            ctrl_json(st, "GET", "/proxies", None, Duration::from_secs(10)),
        );
        if let Ok(data) = configs {
            let get_i = |key: &str| data.get(key).and_then(|v| v.as_i64());
            let get_b = |key: &str| data.get(key).and_then(|v| v.as_bool());
            let get_s = |key: &str| data.get(key).and_then(|v| v.as_str()).unwrap_or("");
            if let Some(v) = get_i("mixed-port") {
                cfg.mixed_port = v;
            }
            if let Some(v) = get_i("socks-port") {
                cfg.socks_port = v;
            }
            if let Some(v) = get_i("port") {
                cfg.port = v;
            }
            if let Some(v) = get_b("allow-lan") {
                cfg.allow_lan = v;
            }
            if let Some(v) = get_b("ipv6") {
                cfg.ipv6 = v;
            }
            if let Some(v) = get_b("tun").or_else(|| {
                data.get("tun")
                    .and_then(|v| v.get("enable"))
                    .and_then(|v| v.as_bool())
            }) {
                cfg.tun = v;
            }
            if !get_s("mode").is_empty() {
                cfg.mode = get_s("mode").to_string();
            }
            if !get_s("log-level").is_empty() {
                let lvl = get_s("log-level");
                cfg.log_level = if lvl == "warn" { "warning".to_string() } else { lvl.to_string() };
            }
        }
        if let Ok(reply) = &ver {
            version = serde_json::from_slice::<Value>(&reply.body)
                .ok()
                .and_then(|data| {
                    data.get("version")
                        .and_then(|v| v.as_str())
                        .map(str::to_string)
                })
                .unwrap_or_default();
        }
        if let Ok(data) = proxies {
            groups_summary = groups_summary_from(&data);
        }
    }

    // Snapshot `st.hist` and drop the mutex before scanning `/proc`, reading
    // `index.json`, or querying UCI so the sampler loop is never blocked.
    let (
        up_rate,
        down_rate,
        peak_up,
        peak_down,
        total_up,
        total_dn,
        up_hist,
        down_hist,
        outbound_ip,
        outbound_ip6,
        outbound_cc,
        outbound_org,
        quality,
        ipinfo,
    ) = {
        let hist = st.hist.lock().unwrap();
        if running {
            stats_conns = hist.conn_count;
        }
        let up_rate = hist.up.last().copied().unwrap_or(0.0);
        let down_rate = hist.down.last().copied().unwrap_or(0.0);
        let quality = match &hist.ipinfo {
            Some(info) => json!({"type": info.quality_type(), "level": info.quality_level()}),
            None => {
                json!({"type": "直连", "level": if hist.outbound_ok { "正常" } else { "未知" }})
            }
        };
        let ipinfo = hist.ipinfo.as_ref().map(|info| {
            json!({
                "ip": info.ip,
                "country": info.country,
                "countryCode": info.country_code,
                "city": info.city,
                "colo": info.colo,
                "cfTrace": info.cf_trace.iter().map(|(k, v)| json!({ "key": k, "value": v }))
                    .collect::<Vec<_>>(),
                "isp": info.isp,
                "org": info.org,
                "asn": info.asn,
                "proxy": info.proxy,
                "hosting": info.hosting,
                "mobile": info.mobile,
            })
        });
        (
            up_rate,
            down_rate,
            hist.peak_up,
            hist.peak_down,
            hist.total_up,
            hist.total_dn,
            hist.up.clone(),
            hist.down.clone(),
            hist.outbound_ip.clone(),
            hist.outbound_ip6.clone(),
            hist.outbound_cc.clone(),
            hist.outbound_org.clone(),
            quality,
            ipinfo,
        )
    };

    let pid = core_pid();
    let core_rss = if pid != 0 { rss_bytes(pid) } else { 0.0 };
    let profile = profiles::load_profiles(st)
        .iter()
        .find(|p| p.active)
        .map(|p| profiles::profile_payload(st, p))
        .unwrap_or_else(|| json!({}));

    let dns_json = json!({
        "enable": cfg.dns_enable,
        "enhanced-mode": if cfg.dns_mode.is_empty() { "redir-host" } else { cfg.dns_mode.as_str() },
        "nameserver": cfg.dns_nameservers,
        "default-nameserver": cfg.dns_default_nameservers,
        "fake-ip-range": if cfg.dns_fake_ip_range.is_empty() { "198.18.0.1/16" } else { cfg.dns_fake_ip_range.as_str() },
        "fake-ip-filter": cfg.dns_fake_ip_filter,
    });
    let quic_mode = {
        let q = uci_value("flclash.proxy.quic");
        if q.is_empty() {
            "proxy".to_string()
        } else {
            q
        }
    };
    let offload_state = if uci_value("flclash.proxy.offload_disabled_by_us") == "1" {
        "disabled_by_flclash"
    } else {
        "user"
    };

    json!({
        "running": running,
        "version": version,
        "coreVersion": version,
        "apiVersion": env!("CARGO_PKG_VERSION"),
        "uptime": if pid != 0 { core_uptime(pid) } else { 0.0 },
        "mode": cfg.mode,
        "outboundIp": outbound_ip,
        "outboundIp6": outbound_ip6,
        "countryCode": outbound_cc,
        "organization": outbound_org,
        "ipInfo": ipinfo,
        "ipRefreshing": st.ip_refreshing.load(std::sync::atomic::Ordering::Relaxed),
        "ipSampledAt": st.ip_sampled_at.load(std::sync::atomic::Ordering::Relaxed),
        "quality": quality,
        "localIp": local_ipv4(),
        "mixedPort": cfg.mixed_port,
        "socksPort": cfg.socks_port,
        "httpPort": cfg.port,
        "systemProxy": proxy_enabled(),
        "proxyLan": proxy_wish(),
        "proxyMode": proxy_mode(),
        "ipv6Mode": ipv6_mode(),
        "quic": quic_mode,
        "portMode": port_mode(),
        "portList": port_list(),
        "offload": offload_state,
        "takeoverState": proxy_state(),
        "tun": cfg.tun,
        "dnsMode": cfg.dns_mode,
        "allowLan": cfg.allow_lan,
        "ipv6Enabled": cfg.ipv6,
        "logLevel": cfg.log_level,
        "dns": dns_json,
        "traffic": {
            "up": up_rate, "down": down_rate,
            "upRate": up_rate, "downRate": down_rate,
            "peakUp": peak_up, "peakDown": peak_down,
            "totalUp": total_up, "totalDown": total_dn,
            "history": {"up": up_hist, "down": down_hist},
        },
        "memory": {"app": rss_bytes(std::process::id()), "core": core_rss},
        "services": [],
        "stats": {"connections": stats_conns, "requests": 0, "dns": 0},
        "profile": profile,
        "proxyGroups": groups_summary,
        "generatedAt": crate::events::now_millis(),
    })
}

/// `GET /status`: served from the sampler's snapshot so REST readers and
/// WebSocket subscribers observe the same object (no per-client probing).
pub async fn status(State(st): State<Arc<AppState>>) -> Response {
    if st.snapshot_age_ms() < 3000 {
        return ok_json((*st.snapshot()).clone());
    }
    let value = status_payload(&st).await;
    ok_json(value)
}

/// POST /ipinfo/refresh — kick off an immediate outbound-IP profile lookup.
///
/// The chain can take well over a minute (CF trace + geo/ISP enrichment), so
/// this returns as soon as the lookup is scheduled. The dashboard follows
/// `ipRefreshing` in /status and repaints when `ipSampledAt` changes.
pub async fn ipinfo_refresh(State(st): State<Arc<AppState>>) -> Response {
    if st.ip_refreshing.load(std::sync::atomic::Ordering::Relaxed) {
        // A scheduled sample may be running with a snapshot that has not
        // caught up yet; make the button show "refreshing", not a failure.
        st.note_ip_refresh(true);
        return ok_json(json!({"ok": true, "running": true, "started": false}));
    }
    // Reserve the slot before spawning so a double click cannot queue two
    // chains while the first one is still starting.
    st.ip_refreshing
        .store(true, std::sync::atomic::Ordering::Relaxed);
    // Commit the flag to the cached /status snapshot before returning; REST
    // serves that snapshot for 3 s and would otherwise report false + the old
    // sample, which the dashboard interpreted as "refresh failed".
    st.note_ip_refresh(true);
    let bg = st.clone();
    tokio::spawn(async move {
        let ok = crate::ipinfo::refresh_now_retry(&bg, 3).await;
        // Publish the new sample (or the preserved stale one) immediately
        // instead of waiting for the next 2.5 s status sampler.
        crate::loops::refresh_snapshot(&bg).await;
        if !ok {
            bg.bus
                .publish("status", "ipinfo.refresh", json!({"ok": false}));
        }
    });
    ok_json(json!({"ok": true, "running": true, "started": true}))
}

/// Full state for a new WebSocket client (or an explicit `sync`/gap resync):
/// status + proxies + profiles + tasks + core capabilities. Everything here
/// is also available over REST, and both come from the same builders.
pub async fn snapshot_payload(st: &AppState) -> Value {
    let status = status_payload(st).await;
    let running = status
        .get("running")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let proxies = if running {
        match proxies_payload(st).await {
            Ok(mut payload) => {
                payload["running"] = json!(true);
                payload
            }
            Err(_) => json!({"groups": [], "nodes": [], "running": false}),
        }
    } else {
        json!({"groups": [], "nodes": [], "running": false})
    };
    let profiles = profiles::list_payload(st);
    json!({
        "protocol": crate::events::PROTOCOL_VERSION,
        "bootId": st.boot_id,
        "sequence": st.bus.last_sequence(),
        "generatedAt": crate::events::now_millis(),
        "status": status,
        "proxies": proxies,
        "profiles": profiles,
        "tasks": st.tasks.list(),
        "capabilities": crate::core::capabilities(),
    })
}

pub async fn tasks_list(State(st): State<Arc<AppState>>) -> Response {
    ok_json(json!({"tasks": st.tasks.list()}))
}

pub async fn task_get(State(st): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    match st.tasks.get(&id) {
        Some(task) => ok_json(json!({"task": task})),
        None => fail_json(StatusCode::NOT_FOUND, "任务不存在或已过期"),
    }
}

pub async fn core_capabilities(State(st): State<Arc<AppState>>) -> Response {
    ok_json(crate::core::payload(&st).await)
}

/// Realtime transport health for monitoring pages and tests.
pub async fn ws_stats(State(st): State<Arc<AppState>>) -> Response {
    ok_json(json!({
        "clients": st.ws_clients.load(std::sync::atomic::Ordering::Relaxed),
        "busReceivers": st.bus.receivers(),
        "lastSequence": st.bus.last_sequence(),
        "protocol": crate::events::PROTOCOL_VERSION,
        "topics": crate::events::TOPICS,
        "heartbeatSeconds": crate::ws::HEARTBEAT_SECS,
        "compression": ["gzip+base64"],
        "bootId": st.boot_id,
        "uptimeMs": crate::events::now_millis() - st.started_at,
    }))
}

pub async fn version(State(st): State<Arc<AppState>>) -> Response {
    match req(&st, "GET", "/version").await {
        Ok(reply) => ok_raw(reply.body),
        Err(_) => ok_json(json!({"version": "", "meta": false, "running": false})),
    }
}

pub async fn memory(State(_st): State<Arc<AppState>>) -> Response {
    let pid = core_pid();
    let core = if pid != 0 { rss_bytes(pid) } else { 0.0 };
    let app = rss_bytes(std::process::id());
    ok_json(json!({"rss": app + core, "app": app, "core": core}))
}

pub async fn rules(State(st): State<Arc<AppState>>) -> Response {
    match req(&st, "GET", "/rules").await {
        Ok(reply) => ok_raw(reply.body),
        Err(_) => ok_json(json!({"rules": []})),
    }
}

pub async fn providers(State(st): State<Arc<AppState>>) -> Response {
    match req(&st, "GET", "/providers/proxies").await {
        Ok(reply) => ok_raw(reply.body),
        Err(_) => ok_json(json!({"providers": {}})),
    }
}

pub async fn dns_resolve(
    State(_st): State<Arc<AppState>>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let Some(name) = query.get("name").cloned() else {
        return fail_json(StatusCode::BAD_REQUEST, "name is required");
    };
    if name.is_empty() {
        return fail_json(StatusCode::BAD_REQUEST, "name is required");
    }
    let qtype = query.get("type").cloned().unwrap_or_else(|| "A".into());
    let Some(qtype_num) = dns_qtype(&qtype) else {
        return fail_json(StatusCode::BAD_REQUEST, "unsupported record type");
    };
    // All DNS answers come from the native engine, never from the core's
    // controller: the engine applies the same split/cache/rules dnsmasq uses.
    let Some(engine) = crate::dnsengine::engine() else {
        return fail_json(StatusCode::SERVICE_UNAVAILABLE, "DNS engine is not running");
    };
    ok_json(engine.resolve(&name, qtype_num).await)
}

fn dns_qtype(value: &str) -> Option<u16> {
    Some(match value.trim().to_ascii_uppercase().as_str() {
        "A" => 1,
        "NS" => 2,
        "CNAME" => 5,
        "SOA" => 6,
        "PTR" => 12,
        "MX" => 15,
        "TXT" => 16,
        "AAAA" => 28,
        "SRV" => 33,
        "HTTPS" => 65,
        "ANY" => 255,
        _ => return None,
    })
}

pub async fn config_get(State(st): State<Arc<AppState>>) -> Response {
    let cfg = file_config(&st.config_path());
    let running = core_reachable(&st).await;
    let mut live = cfg.clone();
    if running {
        if let Ok(data) = ctrl_json(&st, "GET", "/configs", None, Duration::from_secs(5)).await {
            let get_i = |key: &str| data.get(key).and_then(|v| v.as_i64());
            let get_b = |key: &str| data.get(key).and_then(|v| v.as_bool());
            let get_s = |key: &str| data.get(key).and_then(|v| v.as_str()).unwrap_or("");
            if let Some(v) = get_i("mixed-port") {
                live.mixed_port = v;
            }
            if let Some(v) = get_i("socks-port") {
                live.socks_port = v;
            }
            if let Some(v) = get_i("port") {
                live.port = v;
            }
            if let Some(v) = get_b("allow-lan") {
                live.allow_lan = v;
            }
            if let Some(v) = get_b("ipv6") {
                live.ipv6 = v;
            }
            if let Some(v) = get_b("tun").or_else(|| {
                data.get("tun")
                    .and_then(|v| v.get("enable"))
                    .and_then(|v| v.as_bool())
            }) {
                live.tun = v;
            }
            if !get_s("mode").is_empty() {
                live.mode = get_s("mode").to_string();
            }
            if !get_s("log-level").is_empty() {
                let lvl = get_s("log-level");
                live.log_level = if lvl == "warn" { "warning".to_string() } else { lvl.to_string() };
            }
        }
    }
    let uci_bool = |k: &str, def: bool| -> bool {
        let v = uci_value(k);
        if v.is_empty() {
            def
        } else {
            matches!(v.trim(), "1" | "true" | "on" | "yes")
        }
    };
    let uci_u16 = |k: &str, def: u16| -> u16 {
        uci_value(k).trim().parse::<u16>().ok().filter(|p| *p > 0).unwrap_or(def)
    };
    ok_json(json!({
        "running": running,
        "mode": live.mode,
        "mixedPort": live.mixed_port,
        "socksPort": live.socks_port,
        "httpPort": live.port,
        "redirPort": uci_u16("flclash.proxy.redir_port", 7893),
        "tproxyPort": uci_u16("flclash.proxy.tproxy_port", 7894),
        "allowLan": live.allow_lan,
        "ipv6": live.ipv6,
        "tun": live.tun,
        "dnsMode": live.dns_mode,
        "logLevel": live.log_level,
        "systemProxy": proxy_enabled(),
        "interruptConnections": uci_bool("flclash.main.interrupt_connections", true),
        "autoDisableOffload": uci_bool("flclash.proxy.auto_disable_offload", true),
        "localTakeover": uci_bool("flclash.proxy.local_takeover", true),
        "memLimit": uci_value("flclash.main.mem_limit"),
        "gcPercent": uci_value("flclash.main.gc_percent"),
        "webuiEnabled": uci_bool("flclash.webui.enabled", true),
        "webuiWanAccess": uci_bool("flclash.webui.wan_access", false),
    }))
}

pub async fn config_put(State(st): State<Arc<AppState>>, body: Bytes) -> Response {
    let patch = match body_json(&body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    // Client-side mistakes (bad enum, newline injection, port range) are 400s,
    // not 502s: the old mapping made a rejected save look like a core failure.
    if let Err(err) = crate::config::validate_patch(&patch) {
        return fail_json(StatusCode::BAD_REQUEST, &err);
    }
    match save_config(&st, &patch).await {
        Ok(()) => {
            // Other tabs/config views must see the change without re-polling.
            st.bus.publish(
                "system",
                "system.config",
                json!({"changed": patch, "at": crate::events::now_millis()}),
            );
            crate::loops::refresh_snapshot(&st).await;
            ok_json(json!({"ok": true}))
        }
        Err(err) => bad_gateway(&err),
    }
}

/// GET /node-catalog → per-subscription node names for group-less pickers.
pub async fn node_catalog(State(st): State<Arc<AppState>>) -> Response {
    ok_json(profiles::node_catalog(&st))
}

pub async fn proxies(State(st): State<Arc<AppState>>) -> Response {
    match proxies_payload(&st).await {
        Ok(mut payload) => {
            // An offline payload is already marked running=false; never claim
            // the core is up just because its config could be parsed.
            if payload.get("offline").and_then(|v| v.as_bool()) != Some(true) {
                payload["running"] = json!(true);
            }
            ok_json(payload)
        }
        Err(_) => ok_json(json!({"groups": [], "nodes": [], "running": false})),
    }
}

/// Manual selection with an explicit contract:
///
/// * the request must name a group the node actually belongs to;
/// * a node living in an auto group (url-test / fallback / load-balance) is
///   still switchable if at least one *selector* group contains it — the
///   selector is resolved server-side and reported back (`autoFallback`);
/// * otherwise the call fails with 409 and a Chinese explanation instead of
///   silently doing nothing (the old bug: `PUT` to a non-selector group).
pub async fn proxies_select(State(st): State<Arc<AppState>>, body: Bytes) -> Response {
    let data = match body_json(&body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let group = data
        .get("group")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let name = data
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if name.is_empty() {
        return fail_json(StatusCode::BAD_REQUEST, "name is required");
    }
    if group.len() > 256 || name.len() > 256 {
        return fail_json(StatusCode::BAD_REQUEST, "group or name too long");
    }
    // `group` is optional: a group omitted by a group-less picker, or left over
    // from another subscription, is resolved by node name below. GLOBAL only
    // routes in global mode, so in rule/direct mode resolve a real selector.
    let group = if is_global_group(group) && uci_value("flclash.main.mode") != "global" {
        ""
    } else {
        group
    };
    let request_id = data
        .get("requestId")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    // No core_reachable preflight: liveness is decided by the PUT below (one
    // less 2s round-trip per switch). Keep the selector lookup short as well.
    let proxy_map = match ctrl_json(&st, "GET", "/proxies", None, Duration::from_secs(3)).await {
        Ok(value) => value.get("proxies").and_then(|v| v.as_object()).cloned(),
        Err(err) => {
            // Core is stopped/restarting: stage the choice in UCI instead of
            // failing. It is applied automatically on the next core start.
            let Some(offline) = offline_proxies_payload(&st) else {
                return bad_gateway(&err);
            };
            let (target, fallback) = match offline_selector(&offline, group, name) {
                Ok(value) => value,
                Err(err) => return fail_json(StatusCode::CONFLICT, &err),
            };
            if let Err(err) = save_pending_selection(&target, name).await {
                return fail_json(StatusCode::INTERNAL_SERVER_ERROR, &err);
            }
            st.bus.publish(
                "proxies",
                "proxy.select",
                json!({
                    "group": target,
                    "requestedGroup": group,
                    "name": name,
                    "autoFallback": fallback,
                    "pending": true,
                }),
            );
            return ok_json(json!({
                "ok": true,
                "pending": true,
                "group": target,
                "name": name,
                "autoFallback": fallback,
                "offline": true,
            }));
        }
    };
    let Some(proxy_map) = proxy_map else {
        return bad_gateway("controller returned an unexpected /proxies payload");
    };
    let (target, fallback) = match resolve_selector(&proxy_map, group, name) {
        Ok(value) => value,
        Err(err) => return fail_json(StatusCode::CONFLICT, &err),
    };
    // 境外 DoH 上游的 detour 指向本 selector。先给在途查询一个排空窗口，
    // 避免在节点切换重建出站时把未完成的 DNS 交换记成 ERROR。该等待只影响
    // 手动切换路径，不改变离线暂存或自动测速组的行为。
    tokio::time::sleep(dns_switch_drain()).await;
    let path = format!("/proxies/{}", urlencode(&target));
    match req_body(&st, "PUT", &path, &json!({"name": name}).to_string()).await {
        Ok(reply) if reply.status < 400 => {
            // A 2xx from the controller is not proof the selector actually
            // changed (a stale group id or an auto group can answer OK and
            // keep `now` untouched). Verify before reporting success.
            if let Ok(confirmed) = ctrl_json(
                &st,
                "GET",
                &format!("/proxies/{}", urlencode(&target)),
                None,
                Duration::from_secs(3),
            )
            .await
            {
                let now = confirmed.get("now").and_then(|v| v.as_str()).unwrap_or("");
                if now != name {
                    return fail_json(
                        StatusCode::CONFLICT,
                        &format!(
                            "内核未接受选择：策略组「{}」当前仍为「{}」",
                            target,
                            if now.is_empty() { "—" } else { now }
                        ),
                    );
                }
            }
            // The selector only affects new connections. Close in-flight ones
            // AND drop the fake-ip cache in parallel: without the cache flush
            // a LAN client that reconnects can still be handed the old node's
            // answer. Both are best effort and must not undo the switch.
            let (closed, dns_flush) = tokio::join!(
                close_all_connections(&st),
                req(&st, "POST", "/cache/fakeip/flush")
            );
            let closed = closed.unwrap_or(0);
            let dns_flushed = matches!(dns_flush, Ok(reply) if reply.status < 400);
            // Push the change to every connected client immediately; the
            // proxy sampler confirms it with a full payload afterwards.
            st.bus.publish_with(
                "proxies",
                "proxy.select",
                json!({
                    "group": target,
                    "requestedGroup": group,
                    "name": name,
                    "autoFallback": fallback,
                }),
                request_id.clone(),
                None,
            );
            // Persist this selection so the next config reload/core start
            // replays it instead of falling back to the group's default
            // `自动选择`. UCI is the only state that survives a mihomo restart.
            let persisted = match save_pending_selection(&target, name).await {
                Ok(()) => true,
                Err(err) => {
                    eprintln!("persist proxy selection failed: {err}");
                    false
                }
            };
            // The egress path changed: refresh the dashboard IP profile in
            // the background (lock serialises it with the scheduled sampler).
            let bg = st.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(2)).await;
                crate::ipinfo::refresh_now(&bg).await;
                crate::loops::refresh_snapshot(&bg).await;
            });
            ok_json(json!({
                "ok": true,
                "group": target,
                "name": name,
                "autoFallback": fallback,
                "persisted": persisted,
                "closed": closed,
                "dnsFlushed": dns_flushed,
            }))
        }
        Ok(reply) => bad_gateway(&format!(
            "controller: {}",
            String::from_utf8_lossy(&reply.body).trim()
        )),
        Err(err) => bad_gateway(&err),
    }
}

pub async fn proxies_delay(State(st): State<Arc<AppState>>, body: Bytes) -> Response {
    let data = match body_json(&body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let name = data.get("name").and_then(|v| v.as_str()).unwrap_or("");
    if name.is_empty() {
        return fail_json(StatusCode::BAD_REQUEST, "name is required");
    }
    if !core_reachable(&st).await {
        return core_down();
    }
    let path = format!(
        "/proxies/{}/delay?timeout=5000&url={}",
        urlencode(name),
        urlencode("https://www.gstatic.com/generate_204")
    );
    match req(&st, "GET", &path).await {
        Ok(reply) => {
            let value = serde_json::from_slice::<Value>(&reply.body)
                .ok()
                .and_then(|v| v.get("delay").and_then(|d| d.as_i64()))
                .unwrap_or(0);
            st.bus.publish(
                "proxies",
                "proxy.delay",
                json!({"name": name, "value": value, "tested": true}),
            );
            ok_json(json!({"name": name, "value": value, "tested": true}))
        }
        Err(err) => bad_gateway(&err),
    }
}

pub async fn proxies_group_delay(State(st): State<Arc<AppState>>, body: Bytes) -> Response {
    let data = match body_json(&body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let group = data.get("group").and_then(|v| v.as_str()).unwrap_or("");
    if group.is_empty() {
        return fail_json(StatusCode::BAD_REQUEST, "group is required");
    }
    if !core_reachable(&st).await {
        return core_down();
    }
    let target = "https://www.gstatic.com/generate_204";
    let path = format!(
        "/group/{}/delay?timeout=5000&url={}",
        urlencode(group),
        urlencode(target)
    );
    // mihomo returns one delay per member here. sing-box's Clash API only
    // health-checks the currently selected member of a selector/urltest
    // group, so the LuCI/WebUI "整组测速" filled just one row (and looked
    // broken). Fall back to the group's member list and probe the missing
    // nodes individually, then merge into the same {name: delay} shape.
    // These two probes are independent: run them concurrently instead of
    // paying native timeout + member-list timeout back to back.
    let (native, members) = tokio::join!(req(&st, "GET", &path), group_member_names(&st, group));
    let mut delays = match &native {
        Ok(reply) => serde_json::from_slice::<Value>(&reply.body)
            .ok()
            .and_then(|v| v.as_object().cloned()),
        Err(_) => None,
    }
    .unwrap_or_default();

    let mut pending: Vec<String> = members
        .into_iter()
        .filter(|name| !delays.contains_key(name))
        .take(64)
        .collect();

    if !pending.is_empty() {
        let futures = pending.drain(..).map(|name| {
            let st = &st;
            async move {
                let path = format!(
                    "/proxies/{}/delay?timeout=5000&url={}",
                    urlencode(&name),
                    urlencode(target)
                );
                let delay = match req(st, "GET", &path).await {
                    Ok(reply) => serde_json::from_slice::<Value>(&reply.body)
                        .ok()
                        .and_then(|v| v.get("delay").and_then(|d| d.as_i64()))
                        .unwrap_or(0),
                    Err(_) => 0,
                };
                (name, delay)
            }
        });
        for (name, delay) in futures_util::future::join_all(futures).await {
            delays.insert(name, Value::from(delay));
        }
    }

    if delays.is_empty() {
        return match native {
            Ok(reply) => ok_raw(reply.body),
            Err(err) => bad_gateway(&err),
        };
    }

    let value = Value::Object(delays);
    st.bus.publish(
        "proxies",
        "proxy.delay.batch",
        json!({"group": group, "delays": value}),
    );
    ok_json(value)
}

/// Names of the direct members of a proxy group (`all` in the Clash API).
/// Missing group metadata is non-fatal: the caller keeps the native delays.
async fn group_member_names(st: &AppState, group: &str) -> Vec<String> {
    let path = format!("/proxies/{}", urlencode(group));
    let reply = match req(st, "GET", &path).await {
        Ok(reply) => reply,
        Err(_) => return Vec::new(),
    };
    serde_json::from_slice::<Value>(&reply.body)
        .ok()
        .and_then(|v| v.get("all").and_then(|a| a.as_array()).cloned())
        .map(|items| {
            items
                .iter()
                .filter_map(|item| item.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

pub async fn connections(State(st): State<Arc<AppState>>) -> Response {
    ok_json(connections_payload(&st).await)
}

/// Close every in-flight connection so a freshly selected node takes effect
/// for existing long-lived connections too (mihomo's selector is new-conn only).
/// mihomo exposes a single `DELETE /connections` for this; sing-box's Clash
/// API may only support per-id deletes, hence the bounded list fallback.
pub(crate) async fn close_all_connections(st: &AppState) -> Result<usize, String> {
    // Official mihomo endpoint: one request, no GET round-trip first.
    if let Ok(reply) = req(st, "DELETE", "/connections").await {
        if reply.status < 400 {
            let closed = serde_json::from_slice::<Value>(&reply.body)
                .ok()
                .and_then(|v| v.get("closed").and_then(|c| c.as_u64()))
                .unwrap_or(0) as usize;
            return Ok(closed);
        }
    }
    // Fallback: enumerate then delete in bounded batches (8 at a time).
    // mihomo returns {"connections":[...]}, some cores return a bare array.
    let list = ctrl_json(st, "GET", "/connections", None, Duration::from_secs(10)).await?;
    let ids: Vec<String> = list
        .get("connections")
        .and_then(|v| v.as_array())
        .or_else(|| list.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|conn| conn.get("id").and_then(|v| v.as_str()))
                .filter(|cid| !cid.is_empty() && cid.len() <= 128)
                .map(|cid| cid.to_string())
                .collect()
        })
        .unwrap_or_default();
    let mut closed = 0usize;
    for batch in ids.chunks(8) {
        let deletes = batch.iter().map(|cid| {
            let path = format!("/connections/{}", urlencode(cid));
            async move { matches!(req(st, "DELETE", &path).await, Ok(reply) if reply.status < 400) }
        });
        closed += futures_util::future::join_all(deletes)
            .await
            .into_iter()
            .filter(|ok| *ok)
            .count();
    }
    Ok(closed)
}

pub async fn connection_close(State(st): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    if id.is_empty() {
        return fail_json(StatusCode::BAD_REQUEST, "missing id");
    }
    if !core_reachable(&st).await {
        return core_down();
    }
    if id == "all" {
        /* 切换节点只对新连接生效：在途的长连接仍走旧节点，调用方要求全部
         * 关闭后，流量才会立即改走新选的节点。 */
        return match close_all_connections(&st).await {
            Ok(closed) => ok_json(json!({ "ok": true, "closed": closed })),
            Err(err) => bad_gateway(&err),
        };
    }
    let path = format!("/connections/{}", urlencode(&id));
    match req(&st, "DELETE", &path).await {
        Ok(reply) if reply.status < 400 => ok_json(json!({"ok": true})),
        Ok(reply) => bad_gateway(&format!(
            "controller: {}",
            String::from_utf8_lossy(&reply.body).trim()
        )),
        Err(err) => bad_gateway(&err),
    }
}

/// GET /dns/queries — the WebUI's historical DNS-query view.
/// Rows come from the native DNS engine's audit ring (no core log scraping),
/// mapped into the legacy row shape the page expects.
pub async fn dns_queries(State(_st): State<Arc<AppState>>) -> Response {
    // The WebUI "DNS 查询" view keeps its historical row shape, fed by the
    // native engine's audit ring rather than the old core debug log.
    let Some(engine) = crate::dnsengine::engine() else {
        return ok_json(json!([]));
    };
    let rows: Vec<Value> = engine
        .queries(400, "")
        .into_iter()
        .map(|record| {
            let origin = match record.group.as_str() {
                "direct" => "直连",
                "proxy" => "代理",
                "block" => "屏蔽",
                _ => "其他",
            };
            let result = if !record.answers.is_empty() {
                record.answers.join(", ")
            } else {
                match record.rcode {
                    0 => "空应答".to_string(),
                    2 => "SERVFAIL".to_string(),
                    3 => "NXDOMAIN".to_string(),
                    5 => "REFUSED".to_string(),
                    other => format!("RCODE {other}"),
                }
            };
            json!({
                "time": record.ts * 1000,
                "domain": record.domain,
                "qtype": record.qtype,
                "origin": origin,
                "result": result,
                "source": record.upstream,
                "elapsed": record.latency_ms,
                "cached": record.cached,
                "stale": record.stale,
                "rule": record.rule,
                "client": record.client,
            })
        })
        .collect();
    ok_json(json!(rows))
}

pub async fn dns_flush(State(st): State<Arc<AppState>>) -> Response {
    if let Some(engine) = crate::dnsengine::engine() {
        engine.flush();
    }
    let _ = req(&st, "POST", "/cache/fakeip/flush").await;
    ok_json(json!({"ok": true}))
}

pub async fn dns_engine_status() -> Response {
    match crate::dnsengine::engine() {
        Some(engine) => ok_json(engine.status()),
        None => fail_json(StatusCode::SERVICE_UNAVAILABLE, "DNS engine is not running"),
    }
}

pub async fn dns_engine_queries(
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let limit = query
        .get("limit")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(200)
        .clamp(1, 1000);
    let filter = query.get("q").cloned().unwrap_or_default();
    let filter = filter.chars().take(64).collect::<String>();
    let rows = crate::dnsengine::engine()
        .map(|engine| serde_json::to_value(engine.queries(limit, &filter)).unwrap_or_default())
        .unwrap_or_else(|| json!([]));
    ok_json(json!({ "queries": rows }))
}

pub async fn dns_engine_flush() -> Response {
    match crate::dnsengine::engine() {
        Some(engine) => {
            engine.flush();
            // The escape set mirrors the in-memory failed-IP registry; leaving
            // it behind after a manual flush keeps redirecting LAN traffic to
            // the escape proxy until its per-element timeout expires.
            crate::rules::clear_failed_direct_ips();
            ok_json(json!({"ok": true}))
        }
        None => fail_json(StatusCode::SERVICE_UNAVAILABLE, "DNS engine is not running"),
    }
}

pub async fn dns_engine_reload() -> Response {
    match crate::dnsengine::engine() {
        Some(engine) => {
            engine.reload();
            ok_json(json!({"ok": true}))
        }
        None => fail_json(StatusCode::SERVICE_UNAVAILABLE, "DNS engine is not running"),
    }
}

pub async fn dns_engine_rules_update() -> Response {
    match crate::dnsengine::engine() {
        Some(engine) => {
            engine.update_rules();
            ok_json(json!({"ok": true, "accepted": true}))
        }
        None => fail_json(StatusCode::SERVICE_UNAVAILABLE, "DNS engine is not running"),
    }
}

pub async fn dns_engine_config(Json(body): Json<Value>) -> Response {
    match tokio::task::spawn_blocking(move || crate::dnsengine::Engine::update_config(&body)).await
    {
        Ok(Ok(())) => ok_json(json!({"ok": true})),
        Ok(Err(error)) => fail_json(StatusCode::BAD_REQUEST, &error),
        Err(error) => fail_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("task failed: {error}"),
        ),
    }
}

pub async fn dns_engine_resolve(
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let Some(name) = query.get("name").cloned().filter(|value| !value.is_empty()) else {
        return fail_json(StatusCode::BAD_REQUEST, "name is required");
    };
    let qtype = query.get("type").cloned().unwrap_or_else(|| "A".into());
    let Some(qtype_num) = dns_qtype(&qtype) else {
        return fail_json(StatusCode::BAD_REQUEST, "unsupported record type");
    };
    let Some(engine) = crate::dnsengine::engine() else {
        return fail_json(StatusCode::SERVICE_UNAVAILABLE, "DNS engine is not running");
    };
    ok_json(engine.resolve(&name, qtype_num).await)
}

pub async fn logs(State(st): State<Arc<AppState>>) -> Response {
    let hist = st.hist.lock().unwrap();
    let out: Vec<Value> = hist
        .logs
        .iter()
        .map(|entry| json!({"time": entry.time, "level": entry.level, "message": entry.message}))
        .collect();
    ok_json(json!(out))
}

/// GET /logs/raw — tail of the 256 KiB file-backed syslog ring. The LuCI
/// page parses the same `<weekday> <month> <day> ...` lines as `logread`, but
/// no longer depends on the 128 KiB system log_size.
pub async fn logs_clear(State(st): State<Arc<AppState>>) -> Response {
    let (path, bytes) = {
        let mut ring = st.log_ring.lock().unwrap();
        ring.clear();
        (ring.path().to_path_buf(), ring.bytes())
    };
    let persisted = tokio::task::spawn_blocking(move || crate::logring::write_snapshot(&path, &[]))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false);
    ok_json(json!({"ok": true, "bytes": bytes, "persisted": persisted}))
}

pub async fn logs_raw(
    State(st): State<Arc<AppState>>,
    Query(query): Query<std::collections::HashMap<String, String>>,
) -> Response {
    let max = query
        .get("lines")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(240)
        .clamp(1, 8000);
    let keyword = query.get("keyword").cloned().unwrap_or_default();
    let keyword = keyword.chars().take(64).collect::<String>();
    let source = query.get("source").cloned().unwrap_or_else(|| "all".into());
    let source = match source.as_str() {
        "api" | "core" | "profile" => source.as_str(),
        _ => "all",
    };
    let ring = st.log_ring.lock().unwrap();
    ok_json(json!({
        "lines": ring.filtered_tail(max, &keyword, source),
        "bytes": ring.bytes(),
        "limit": ring.limit(),
    }))
}

pub async fn system_proxy(State(st): State<Arc<AppState>>) -> Response {
    let config_path = st.config_path();
    let cfg = tokio::task::spawn_blocking(move || file_config(&config_path))
        .await
        .unwrap_or_default();
    // The controller address is configurable; reporting a hard-coded 9097 made
    // the read-only summary wrong as soon as external_controller changed.
    let api_port = st
        .controller
        .rsplit(':')
        .next()
        .and_then(|p| p.parse::<i64>().ok())
        .unwrap_or(9097);
    ok_json(json!({
        "backend": "flclash",
        "mixed_port": cfg.mixed_port,
        "clash_api_port": api_port,
        "tun_name": "",
        "routing_mode": cfg.mode,
        "ipv6_support": cfg.ipv6,
        "running": core_reachable(&st).await,
        "read_only": true,
        "source": "flclash-api",
    }))
}

/// GET /diagnostics — redacted text bundle for issue reports.
pub async fn diagnostics(State(st): State<Arc<AppState>>) -> Response {
    let st_bg = st.clone();
    match tokio::task::spawn_blocking(move || crate::diagnostics::generate(&st_bg)).await {
        Ok(text) => ok_json(json!({
            "ok": true,
            "redacted": true,
            "generatedAt": crate::events::now_millis(),
            "text": text,
        })),
        Err(err) => fail_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("诊断生成失败: {err}"),
        ),
    }
}

pub async fn profiles_get(State(st): State<Arc<AppState>>) -> Response {
    ok_json(profiles::list_payload(&st))
}

pub async fn profiles_import(State(st): State<Arc<AppState>>, body: Bytes) -> Response {
    let data = match body_json(&body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let url = data
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if url.is_empty() {
        return fail_json(StatusCode::BAD_REQUEST, "url is required");
    }
    let agent = data
        .get("userAgent")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if agent.len() > 512 || agent.chars().any(|c| c.is_control()) {
        return fail_json(StatusCode::BAD_REQUEST, "userAgent 非法");
    }
    let agent = if agent.is_empty() { None } else { Some(agent) };
    // Long operation: answer immediately with a task id, stream progress and
    // the final result on the `tasks` topic (survives a client disconnect).
    let handle = st.tasks.begin("profile.import", "导入订阅", None);
    let task_id = handle.id().to_string();
    handle.progress(5.0, "下载订阅");
    let st_bg = st.clone();
    tokio::spawn(async move {
        match profiles::import_profile(&st_bg, &url, agent.as_deref()).await {
            Ok(item) => {
                let payload = profiles::profile_payload(&st_bg, &item);
                st_bg.bus.publish(
                    "profiles",
                    "profiles.changed",
                    profiles::list_payload(&st_bg),
                );
                crate::loops::refresh_snapshot(&st_bg).await;
                handle.succeed(json!({"profile": payload}));
            }
            Err(err) => handle.fail(&err),
        }
    });
    accepted(task_id)
}

/// POST /profiles/import-local {name?,text} — a local YAML/share-link body.
pub async fn profiles_import_local(State(st): State<Arc<AppState>>, body: Bytes) -> Response {
    let data = match body_json(&body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let name = data
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let text = data
        .get("text")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if text.trim().is_empty() {
        return fail_json(StatusCode::BAD_REQUEST, "text is required");
    }
    let handle = st.tasks.begin("profile.import", "导入本地配置", None);
    let task_id = handle.id().to_string();
    let st_bg = st.clone();
    tokio::spawn(async move {
        let result = tokio::task::spawn_blocking({
            let st_bg = st_bg.clone();
            move || profiles::import_local(&st_bg, &name, &text)
        })
        .await;
        match result {
            Ok(Ok(item)) => {
                let payload = profiles::profile_payload(&st_bg, &item);
                st_bg.bus.publish(
                    "profiles",
                    "profiles.changed",
                    profiles::list_payload(&st_bg),
                );
                crate::loops::refresh_snapshot(&st_bg).await;
                handle.succeed(json!({"profile": payload}));
            }
            Ok(Err(err)) => handle.fail(&err),
            Err(err) => handle.fail(&format!("导入任务失败: {err}")),
        }
    });
    accepted(task_id)
}

/// POST /profiles/update-all — refresh every URL profile sequentially.
pub async fn profiles_update_all(State(st): State<Arc<AppState>>) -> Response {
    let handle = st.tasks.begin("profile.update_all", "更新全部订阅", None);
    let task_id = handle.id().to_string();
    let st_bg = st.clone();
    tokio::spawn(async move {
        /* The backend owns the whole fan-out: every URL subscription is
         * attempted in one task, with bounded parallelism so one slow airport
         * cannot stall the rest. Every attempt writes a classified log line. */
        let profiles: Vec<_> = profiles::load_profiles(&st_bg)
            .into_iter()
            .filter(|item| !item.url.is_empty())
            .collect();
        let total = profiles.len();
        if total == 0 {
            handle.succeed(json!({"updated": 0, "total": 0, "failed": 0, "results": []}));
            return;
        }

        let mut stream = stream::iter(profiles.into_iter().enumerate().map(|(index, item)| {
            let st = st_bg.clone();
            let id = item.id;
            let name = item.name;
            async move {
                let outcome = profiles::update_profile(&st, &id).await;
                (index, id, name, outcome)
            }
        }))
        .buffer_unordered(3);

        let mut results = Vec::with_capacity(total);
        let mut succeeded = 0usize;
        let mut failed = 0usize;
        let mut done = 0usize;
        while let Some((index, id, name, outcome)) = stream.next().await {
            done += 1;
            let (ok, detail) = match &outcome {
                Ok(_) => {
                    succeeded += 1;
                    (true, "更新成功".to_string())
                }
                Err(err) => {
                    failed += 1;
                    (false, crate::ctrl::redact_error(err))
                }
            };
            crate::logring::push_app_log(
                &st_bg,
                "profile.update",
                if ok { "info" } else { "error" },
                &format!("{}：{}", name, detail),
            );
            handle.progress(
                done as f64 * 100.0 / total as f64,
                &format!("{}/{} {}", done, total, name),
            );
            results.push(json!({
                "index": index,
                "id": id,
                "name": name,
                "ok": ok,
                "detail": detail
            }));
        }
        results.sort_by_key(|v| v["index"].as_u64().unwrap_or(0));

        st_bg.bus.publish(
            "profiles",
            "profiles.changed",
            profiles::list_payload(&st_bg),
        );
        crate::loops::refresh_snapshot(&st_bg).await;
        handle.succeed(json!({
            "updated": succeeded,
            "total": total,
            "failed": failed,
            "results": results
        }));
    });
    accepted(task_id)
}

pub async fn profiles_apply(State(st): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    let handle = st.tasks.begin("profile.apply", "应用配置", None);
    let task_id = handle.id().to_string();
    let st_bg = st.clone();
    tokio::spawn(async move {
        match profiles::apply_profile(&st_bg, &id).await {
            Ok(()) => {
                st_bg.bus.publish(
                    "profiles",
                    "profiles.changed",
                    profiles::list_payload(&st_bg),
                );
                crate::loops::refresh_snapshot(&st_bg).await;
                handle.succeed(json!({"id": id}));
            }
            Err(err) => handle.fail(&err),
        }
    });
    accepted(task_id)
}

pub async fn profiles_update(State(st): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    let handle = st.tasks.begin("profile.update", "更新订阅", None);
    let task_id = handle.id().to_string();
    let st_bg = st.clone();
    let name = profiles::load_profiles(&st)
        .into_iter()
        .find(|item| item.id == id)
        .map(|item| item.name)
        .unwrap_or_else(|| id.clone());
    tokio::spawn(async move {
        handle.progress(10.0, &format!("正在更新 {}", name));
        match profiles::update_profile(&st_bg, &id).await {
            Ok(result) => {
                crate::logring::push_app_log(
                    &st_bg,
                    "profile.update",
                    "info",
                    &format!("{}：更新成功", name),
                );
                st_bg.bus.publish(
                    "profiles",
                    "profiles.changed",
                    profiles::list_payload(&st_bg),
                );
                crate::loops::refresh_snapshot(&st_bg).await;
                handle.succeed(result);
            }
            Err(err) => {
                let detail = crate::ctrl::redact_error(&err);
                crate::logring::push_app_log(
                    &st_bg,
                    "profile.update",
                    "error",
                    &format!("{}：更新失败：{}", name, detail),
                );
                handle.fail(&detail);
            }
        }
    });
    accepted(task_id)
}

pub async fn profiles_edit(
    State(st): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let patch = match body_json(&body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match profiles::patch_profile(&st, &id, &patch) {
        Ok(()) => {
            st.bus
                .publish("profiles", "profiles.changed", profiles::list_payload(&st));
            ok_json(json!({"ok": true, "id": id}))
        }
        Err(err) => bad_gateway(&err),
    }
}

pub async fn profiles_delete(State(st): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    // Snapshot before removal: if the active subscription is deleted, its
    // nodes must not stay in the live config / on-disk config.yaml either —
    // switch to a remaining subscription and drop the stale node selection.
    let before = profiles::load_profiles(&st);
    let was_active = before.iter().any(|p| p.id == id && p.active);
    let fallback = before
        .iter()
        .find(|p| p.id != id)
        .map(|p| p.id.clone());
    match profiles::delete_profile(&st, &id) {
        Ok(()) => {
            st.bus
                .publish("profiles", "profiles.changed", profiles::list_payload(&st));
            if !was_active {
                return ok_json(json!({"ok": true, "id": id}));
            }
            let handle = st.tasks.begin("profile.apply", "删除当前订阅后切换后备配置", None);
            let task_id = handle.id().to_string();
            let st_bg = st.clone();
            tokio::spawn(async move {
                let _ = clear_pending_selection().await;
                if let Some(fallback_id) = fallback {
                    match profiles::apply_profile(&st_bg, &fallback_id).await {
                        Ok(()) => {
                            st_bg.bus.publish(
                                "profiles",
                                "profiles.changed",
                                profiles::list_payload(&st_bg),
                            );
                            handle.succeed(json!({"ok": true, "id": id, "fallback": fallback_id}));
                        }
                        Err(err) => handle.fail(&format!("删除已完成，但切换后备订阅失败: {err}")),
                    }
                } else {
                    handle.succeed(json!({"ok": true, "id": id}));
                }
            });
            accepted(task_id)
        }
        Err(err) => bad_gateway(&err),
    }
}

pub async fn service_action(
    State(st): State<Arc<AppState>>,
    Path(action): Path<String>,
) -> Response {
    if !matches!(action.as_str(), "start" | "stop" | "restart") {
        return fail_json(StatusCode::BAD_REQUEST, "unsupported service action");
    }
    let handle = st.tasks.begin("service", "内核服务", None);
    let task_id = handle.id().to_string();
    let st_bg = st.clone();
    tokio::spawn(async move {
        match profiles::service(&st_bg, &action).await {
            Ok(()) => {
                if matches!(action.as_str(), "start" | "restart") {
                    // Wait for the controller before applying a staged node;
                    // an immediate GET right after init start races the core.
                    profiles::wait_core(&st_bg, 10).await;
                    if let Err(err) = apply_pending_selection(&st_bg).await {
                        eprintln!("flclash: pending node not applied: {err}");
                    }
                }
                st_bg.bus.publish(
                    "system",
                    "system.service",
                    json!({"action": action, "state": "done"}),
                );
                crate::loops::refresh_snapshot(&st_bg).await;
                handle.succeed(json!({"action": action}));
            }
            Err(err) => handle.fail(&err),
        }
    });
    accepted(task_id)
}

/// LAN transparent-proxy takeover, ShellClash-style: nft REDIRECT/TPROXY plus
/// DNS hijack handled by the Rust rules engine (`flclash-api --rules`). Never touches
/// the router's own outbound path, so the management plane stays alive.
pub async fn proxy_status(State(st): State<Arc<AppState>>) -> Response {
    let config_path = st.config_path();
    let (proxy_mode_value, ipv6_value, state, cfg) = tokio::task::spawn_blocking(move || {
        (proxy_mode(), ipv6_mode(), proxy_state(), file_config(&config_path))
    })
    .await
    .unwrap_or_else(|_| ("off".into(), "proxy".into(), "off".into(), Default::default()));
    let enabled = proxy_mode_value != "off";
    let core_running = core_reachable(&st).await;
    let (backend_out, rules_out, lan_out) = tokio::join!(
        crate::ctrl::rules_action("backend", std::time::Duration::from_secs(5)),
        crate::ctrl::rules_action("status", std::time::Duration::from_secs(5)),
        crate::ctrl::rules_action("lan", std::time::Duration::from_secs(5)),
    );
    let backend = backend_out
        .ok()
        .and_then(|o| {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            (s == "nftables").then_some(s)
        })
        .unwrap_or_else(|| "nftables".to_string());
    let rules = rules_out.map(|o| o.status.success()).unwrap_or(false);
    let lan_if = lan_out
        .ok()
        .and_then(|o| {
            if !o.status.success() {
                return None;
            }
            let value = String::from_utf8_lossy(&o.stdout).trim().to_string();
            (!value.is_empty()).then_some(value)
        })
        .unwrap_or_else(|| "br-lan".into());
    ok_json(json!({
        "enabled": enabled,
        "proxyWish": enabled,
        "proxyMode": proxy_mode_value,
        "ipv6Mode": ipv6_value,
        "takeover": state.clone(),
        "coreRunning": core_running,
        "mode": cfg.mode,
        "tunConfigured": cfg.tun,
        "tunActive": core_running && state == "tun",
        "rulesActive": rules,
        "firewallBackend": backend,
        "lanInterface": lan_if,
        "dnsPort": 1053,
        "redirPort": 7893,
        "tproxyPort": 7894,
    }))
}

/// After a proxy state change the nft rules and DNS hand-off only affect NEW
/// flows. mihomo keeps established connections alive, so a browser tab opened
/// before takeover keeps using the old (direct / stale-node) path. Drop every
/// in-flight connection best-effort so the new state takes effect immediately.
/// This never fails the parent operation: the rules/DNS convergence already
/// succeeded, and a core that is stopping simply has nothing to close.
async fn drop_stale_connections_after_switch(st: &AppState) {
    let closed = close_all_connections(st).await.unwrap_or(0);
    st.bus.publish(
        "system",
        "system.proxy",
        json!({"staleConnectionsClosed": closed}),
    );
}

pub async fn proxy_toggle(State(st): State<Arc<AppState>>, Path(action): Path<String>) -> Response {
    if !matches!(action.as_str(), "start" | "stop" | "restart") {
        return fail_json(StatusCode::BAD_REQUEST, "action must be start or stop");
    }
    // The state machine has no `restart` verb; start re-reads the current mode
    // and converges, which is the same semantics for this endpoint.
    let script_action = if action == "restart" {
        "start"
    } else {
        action.as_str()
    };
    let output = crate::ctrl::rules_action(script_action, std::time::Duration::from_secs(30)).await;
    match output {
        Ok(out) if out.status.success() => {
            // Takeover on/off has converged (dns_on/dns_off included). Now make
            // it visible to already-open browser connections as well.
            drop_stale_connections_after_switch(&st).await;
            st.bus
                .publish("system", "system.proxy", json!({"action": action}));
            crate::loops::refresh_snapshot(&st).await;
            // The helper owns the live state ("on"/"tun"/"off"). Do not
            // overwrite a successful TUN convergence with a generic "on".
            ok_json(json!({"ok": true, "action": action}))
        }
        Ok(out) => bad_gateway(&format!(
            "{}: {}",
            action,
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(err) => bad_gateway(&err),
    }
}

/// PUT /proxy/mode {mode}: off|redirect|tproxy|tun. Mode is the single source
/// of truth; stop() also disables a previously active TUN.
pub async fn proxy_mode_set(State(st): State<Arc<AppState>>, body: Bytes) -> Response {
    let data = match body_json(&body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let mode = data.get("mode").and_then(|v| v.as_str()).unwrap_or("");
    if !matches!(mode, "off" | "redirect" | "tproxy" | "tun") {
        return fail_json(
            StatusCode::BAD_REQUEST,
            "mode must be off|redirect|tproxy|tun",
        );
    }
    for (key, value) in [
        ("flclash.proxy.mode", mode),
        (
            "flclash.proxy.enabled",
            if mode == "off" { "0" } else { "1" },
        ),
    ] {
        let out = crate::ctrl::run_command_timeout(
            "uci",
            &["set", &format!("{key}={value}")],
            std::time::Duration::from_secs(5),
        )
        .await;
        if !matches!(&out, Ok(o) if o.status.success()) {
            return bad_gateway(&format!("uci set {key} failed"));
        }
    }
    let commit = crate::ctrl::run_command_timeout(
        "uci",
        &["commit", "flclash"],
        std::time::Duration::from_secs(5),
    )
    .await;
    if !matches!(&commit, Ok(o) if o.status.success()) {
        return bad_gateway("uci commit flclash failed");
    }
    crate::config::invalidate_uci_cache();
    let action = if mode == "off" { "stop" } else { "start" };
    let output = crate::ctrl::rules_action(action, std::time::Duration::from_secs(30)).await;
    match output {
        Ok(out) if out.status.success() => {
            // Mode change (including off) converged DNS + nft rules. Clear
            // in-flight connections so the new mode applies to open tabs too.
            drop_stale_connections_after_switch(&st).await;
            st.bus.publish(
                "system",
                "system.proxy",
                json!({"mode": mode, "takeover": proxy_state()}),
            );
            crate::loops::refresh_snapshot(&st).await;
            ok_json(json!({"ok": true, "mode": mode, "takeover": proxy_state()}))
        }
        Ok(out) => bad_gateway(&format!(
            "rules {action}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )),
        Err(err) => bad_gateway(&format!("rules: {err}")),
    }
}

// ------------------------------------------------------------ core management

pub async fn core_info(State(_st): State<Arc<AppState>>) -> Response {
    let info = tokio::task::spawn_blocking(crate::coremgmt::info)
        .await
        .unwrap_or_else(|_| json!({}));
    ok_json(info)
}

/// 严格校验更新镜像前缀。README 约定镜像是"拼在完整 URL 前的前缀"，所以它
/// 必须是干净的 http(s) 地址：不能带 userinfo / 控制字符 / query / fragment /
/// 路径遍历。尤其 `https://github.com@evil.com/` 这类写法会让朴素的前缀判断
/// 以为 host 是 github.com，实际却把更新流量投毒到 evil.com，必须拒绝。
/// 公网与自建（含 LAN）主机都允许，保留 README 里的自建镜像能力。
#[allow(dead_code)] // exercised by the mirrored-URL unit tests
fn validate_mirror(value: &str) -> Result<(), String> {
    let mirror = value.trim();
    if mirror.is_empty() {
        return Ok(());
    }
    if mirror.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("mirror 不能包含控制字符或空白".into());
    }
    let rest = if let Some(r) = mirror
        .strip_prefix("https://")
        .or_else(|| mirror.strip_prefix("HTTPS://"))
    {
        r
    } else if let Some(r) = mirror
        .strip_prefix("http://")
        .or_else(|| mirror.strip_prefix("HTTP://"))
    {
        r
    } else {
        return Err("mirror 必须是 http(s):// 前缀".into());
    };
    let authority_end = rest
        .find(|c| matches!(c, '/' | '?' | '#'))
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') {
        // userinfo 既不合法，也可能把假 host 藏在 `真实域名@恶意域名` 里。
        return Err("mirror 主机非法（不能有 userinfo）".into());
    }
    let (host, port, ipv6) = if let Some(inner) = authority.strip_prefix('[') {
        let end = inner
            .find(']')
            .ok_or_else(|| "mirror IPv6 主机格式错误".to_string())?;
        let host = &inner[..end];
        let tail = &inner[end + 1..];
        let port = if tail.is_empty() {
            None
        } else {
            Some(
                tail.strip_prefix(':')
                    .ok_or_else(|| "mirror 端口格式错误".to_string())?,
            )
        };
        (host, port, true)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (host, Some(port), false)
    } else {
        (authority, None, false)
    };
    if host.is_empty() {
        return Err("mirror 缺少主机名".into());
    }
    let host_ok = if ipv6 {
        host.parse::<std::net::Ipv6Addr>().is_ok()
    } else {
        host.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    };
    if !host_ok {
        return Err("mirror 主机名非法".into());
    }
    if let Some(port) = port {
        if port.is_empty() || port.parse::<u16>().is_err() {
            return Err("mirror 端口非法".into());
        }
    }
    let tail = &rest[authority_end..];
    if tail.contains('?') || tail.contains('#') {
        return Err("mirror 不能包含 query/fragment".into());
    }
    let lower = tail.to_ascii_lowercase();
    if tail.contains("..") || tail.contains('\\') || lower.contains("%2e") || lower.contains("%5c")
    {
        return Err("mirror 路径不能包含遍历".into());
    }
    Ok(())
}

// ------------------------------------------------- providers & geo updates
//
// sing-box has no rule-provider controller API: it consumes local `.srs`
// rule-sets compiled at conversion time. The former `GET /providers/rules`
// and `PUT /providers/rules/{name}/update` endpoints only ever reached a dead
// mihomo-only path (502 on sing-box) and have been removed. Proxy providers
// below are kept because sing-box's Clash API does expose `/providers/proxies`.

/// Update one proxy provider (Clash API PUT /providers/proxies/{name}).
pub async fn proxy_provider_update(
    State(st): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Response {
    if name.is_empty() || name.len() > 256 {
        return fail_json(StatusCode::BAD_REQUEST, "invalid provider name");
    }
    if !core_reachable(&st).await {
        return core_down();
    }
    let path = format!("/providers/proxies/{}", urlencode(&name));
    match req_body(&st, "PUT", &path, "").await {
        Ok(reply) if reply.status < 400 => {
            st.bus
                .publish("proxies", "provider.updated", json!({"provider": name}));
            ok_json(json!({"ok": true, "name": name}))
        }
        Ok(reply) => bad_gateway(&format!(
            "controller: {}",
            String::from_utf8_lossy(&reply.body).trim()
        )),
        Err(err) => bad_gateway(&err),
    }
}

pub async fn geo_status(State(st): State<Arc<AppState>>) -> Response {
    let data_dir = std::path::PathBuf::from(&st.data_dir);
    let info = tokio::task::spawn_blocking(move || crate::update::geo_status_json(&data_dir))
        .await
        .unwrap_or_else(|_| json!({}));
    ok_json(info)
}

pub async fn geo_config(State(st): State<Arc<AppState>>, Json(body): Json<Value>) -> Response {
    match tokio::task::spawn_blocking(move || crate::update::save_geo_config(&body)).await {
        Ok(Ok(())) => {
            let data_dir = std::path::PathBuf::from(&st.data_dir);
            let info = tokio::task::spawn_blocking(move || crate::update::geo_status_json(&data_dir))
                .await
                .unwrap_or_else(|_| json!({}));
            ok_json(info)
        }
        Ok(Err(err)) => fail_json(StatusCode::BAD_REQUEST, &err),
        Err(err) => bad_gateway(&format!("task failed: {err}")),
    }
}

/// GeoIP/GeoSite database update via the core's own updater
/// (mihomo POST /upgrade/geo). Long-running: reported as a task.
pub async fn geo_update(State(st): State<Arc<AppState>>) -> Response {
    // sing-box uses its own .srs rule-sets; the controller's /upgrade/geo
    // endpoint only exists in mihomo. Download the CN pair locally, then
    // regenerate + restart so the new rule-sets take effect immediately.
    {
        let handle = st.tasks.begin("system.geo", "更新 Geo 数据", None);
        let task_id = handle.id().to_string();
        handle.progress(5.0, "下载 CN 规则集");
        tokio::spawn(async move {
            let output = crate::ctrl::run_command_timeout(
                crate::ctrl::RULES_BIN,
                &["--geo-update", "sing-box"],
                std::time::Duration::from_secs(180),
            )
            .await;
            match output {
                Ok(out) if out.status.success() => {
                    handle.progress(70.0, "重新生成 sing-box 配置");
                    let mut detail = String::new();
                    match std::fs::read_to_string(st.config_path()) {
                        Ok(yaml) => match crate::singbox::convert(&yaml) {
                            Ok(json_text) => {
                                match crate::preflight::check_singbox_json_async(&json_text).await {
                                    Ok(()) => {
                                        let path =
                                            std::path::Path::new(crate::coremgmt::SINGBOX_JSON);
                                        if let Err(err) =
                                            crate::config::write_atomic(path, json_text.as_bytes())
                                        {
                                            detail =
                                                format!("规则集已更新，但写入转换配置失败: {err}");
                                        } else if let Err(err) =
                                            crate::profiles::service(&st, "restart").await
                                        {
                                            detail = format!("规则集已更新，但内核重启失败: {err}");
                                        }
                                    }
                                    Err(err) => {
                                        detail = format!("规则集已更新，但配置预检失败: {err}")
                                    }
                                }
                            }
                            Err(err) => detail = format!("规则集已更新，但转换失败: {err}"),
                        },
                        Err(err) => detail = format!("规则集已更新，但读取配置失败: {err}"),
                    }
                    if detail.is_empty() {
                        handle
                            .succeed(json!({"ok": true, "detail": "GeoIP / GeoSite 规则集已更新"}));
                    } else {
                        handle.succeed(json!({"ok": true, "warning": detail}));
                    }
                }
                Ok(out) => {
                    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    handle.fail(if err.is_empty() {
                        "geo 规则集更新失败"
                    } else {
                        &err
                    });
                }
                Err(err) => handle.fail(&format!("geo 更新: {err}")),
            }
        });
        return accepted(task_id);
    }

}

/// Full dns: view for the advanced DNS page (file-backed, works core-down).
pub async fn dns_config(State(st): State<Arc<AppState>>) -> Response {
    let config_path = st.config_path();
    let cfg = tokio::task::spawn_blocking(move || file_config(&config_path))
        .await
        .unwrap_or_default();
    ok_json(json!({"dns": cfg.dns_json(), "running": core_reachable(&st).await}))
}

// ------------------------------------------------------------------ LAN ACL

pub async fn acl_get(State(_st): State<Arc<AppState>>) -> Response {
    let (acl, state) = tokio::task::spawn_blocking(|| (crate::acl::load(), proxy_state()))
        .await
        .unwrap_or_else(|_| (Default::default(), "off".into()));
    ok_json(json!({
        "acl": acl.to_json(),
        "takeover": state,
        // The ACL is enforced twice: as nft chains in REDIRECT/TPROXY and as
        // sing-box `bypass`/route rules in TUN, so it applies to every mode.
        "applies": state == "on" || state == "tun",
        "note": "",
    }))
}

pub async fn acl_put(State(st): State<Arc<AppState>>, body: Bytes) -> Response {
    let data = match body_json(&body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let acl = match crate::acl::parse_payload(&data) {
        Ok(a) => a,
        Err(err) => return fail_json(StatusCode::BAD_REQUEST, &err),
    };
    let acl_for_save = acl.clone();
    match tokio::task::spawn_blocking(move || crate::acl::save(&acl_for_save)).await {
        Ok(Ok(())) => {}
        Ok(Err(err)) => return bad_gateway(&err),
        Err(err) => return bad_gateway(&err.to_string()),
    }
    st.bus.publish("system", "acl.changed", acl.to_json());
    // Rebuild live rules so the change takes effect immediately. reapply is
    // a no-op when the proxy is off or in TUN mode.
    let out = crate::ctrl::rules_action("reapply", std::time::Duration::from_secs(20)).await;
    let reapplied = matches!(&out, Ok(o) if o.status.success());
    let detail = match out {
        Ok(o) => String::from_utf8_lossy(&o.stdout).trim().to_string(),
        Err(err) => err,
    };
    ok_json(json!({"ok": true, "acl": acl.to_json(), "reapplied": reapplied, "detail": detail}))
}

// ------------------------------------------------------------- static assets

pub async fn static_index() -> Redirect {
    Redirect::to("/flclash/")
}

pub async fn static_root(State(st): State<Arc<AppState>>) -> Response {
    serve_file(&st, "index.html").await
}

pub async fn static_file(State(st): State<Arc<AppState>>, Path(path): Path<String>) -> Response {
    serve_file(&st, &path).await
}

fn not_found() -> Response {
    (StatusCode::NOT_FOUND, Html("<h1>404</h1>".to_string())).into_response()
}

/// Serves a file below `ui_dir` and nothing else.
///
/// Axum percent-decodes path captures, so `%2F` arrives as a literal `/`:
/// `Path::join` would then treat the value as absolute and serve any file the
/// API runs as (root). `%2E%2E` variants defeat the old `contains("..")` check
/// the same way. The only reliable rule is "the canonical target must stay
/// inside the canonical UI root".
///
/// Async on purpose: a static bundle read is a flash I/O wait, and blocking a
/// Tokio worker stalls every other request (including the WebSocket pusher).
async fn serve_file(st: &Arc<AppState>, rel: &str) -> Response {
    let rel = rel.trim_start_matches('/');
    if rel.is_empty() || rel.contains('\\') || rel.contains('\0') {
        return not_found();
    }
    let root = std::path::Path::new(&st.ui_dir);
    let Ok(root) = tokio::fs::canonicalize(root).await else {
        return not_found();
    };
    let target = root.join(rel);
    let Ok(target) = tokio::fs::canonicalize(&target).await else {
        return not_found();
    };
    if !target.starts_with(&root) {
        return not_found();
    }
    match tokio::fs::read(&target).await {
        Ok(bytes) => {
            let mime = mime_of(&rel);
            (
                [
                    (
                        axum::http::header::CONTENT_TYPE,
                        format!("{}; charset=utf-8", mime),
                    ),
                    // The UI ships unhashed asset names. Without an explicit
                    // policy browsers heuristically cache them, so a deployed
                    // JS fix can keep running as the previous version for days
                    // (exactly what made "manual switching" look broken after
                    // the backend was already fixed).
                    (axum::http::header::CACHE_CONTROL, "no-store".to_string()),
                    (
                        axum::http::header::X_CONTENT_TYPE_OPTIONS,
                        "nosniff".to_string(),
                    ),
                ],
                bytes,
            )
                .into_response()
        }
        Err(_) => not_found(),
    }
}

fn mime_of(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html",
        "css" => "text/css",
        "js" => "application/javascript",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        _ => "application/octet-stream",
    }
}

fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for byte in s.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{:02X}", byte)),
        }
    }
    out
}

// ------------------------------------------------------------- mixin / editor

pub async fn mixin_get(State(st): State<Arc<AppState>>) -> Response {
    let text = std::fs::read_to_string(crate::mixin::mixin_path(&st.data_dir)).unwrap_or_default();
    ok_json(json!({"text": text, "enabled": !text.trim().is_empty()}))
}

pub async fn mixin_put(State(st): State<Arc<AppState>>, body: Bytes) -> Response {
    let data = match body_json(&body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let text = data.get("text").and_then(|v| v.as_str()).unwrap_or("");
    if text.len() > 1 << 20 {
        return fail_json(StatusCode::BAD_REQUEST, "mixin 内容过大");
    }
    match crate::mixin::save_mixin(&st.data_dir, text) {
        Ok(()) => {
            st.bus.publish(
                "system",
                "mixin.changed",
                json!({"enabled": !text.trim().is_empty()}),
            );
            ok_json(json!({"ok": true}))
        }
        Err(err) => fail_json(StatusCode::BAD_REQUEST, &err),
    }
}

/// POST /config/validate {text?, profileId?} → structural check + mixin preview.
pub async fn config_validate(State(st): State<Arc<AppState>>, body: Bytes) -> Response {
    let data = match body_json(&body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let text = if let Some(text) = data.get("text").and_then(|v| v.as_str()) {
        text.to_string()
    } else if let Some(id) = data.get("profileId").and_then(|v| v.as_str()) {
        // The id is user input (URL/path segment): never join it unchecked.
        let Some(path) = profiles::profile_path(&st, id) else {
            return fail_json(StatusCode::BAD_REQUEST, "非法配置 ID");
        };
        match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(_) => return fail_json(StatusCode::NOT_FOUND, "配置不存在"),
        }
    } else {
        match std::fs::read_to_string(st.config_path()) {
            Ok(text) => text,
            Err(_) => return fail_json(StatusCode::NOT_FOUND, "没有可校验的配置"),
        }
    };
    let base_check = crate::mixin::validate_payload(&text);
    match crate::mixin::apply_mixin(&st.data_dir, &text) {
        Ok((merged, touched)) => {
            let merged_check = crate::mixin::validate_payload(&merged);
            ok_json(json!({
                "base": base_check,
                "merged": merged_check,
                "mixinKeys": touched,
                "preview": merged,
            }))
        }
        Err(err) => fail_json(StatusCode::BAD_REQUEST, &err),
    }
}

/// GET /profiles/{id}/raw → the stored (converted) profile YAML for editing.
pub async fn profile_raw(State(st): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    let Some(path) = profiles::profile_path(&st, &id) else {
        return fail_json(StatusCode::BAD_REQUEST, "非法配置 ID");
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => ok_json(json!({"id": id, "text": text})),
        Err(_) => fail_json(StatusCode::NOT_FOUND, "配置不存在"),
    }
}

/// PUT /profiles/{id}/raw {text} → validate, back up, atomic write, re-apply
/// when this profile is the active one.
pub async fn profile_raw_put(
    State(st): State<Arc<AppState>>,
    Path(id): Path<String>,
    body: Bytes,
) -> Response {
    let data = match body_json(&body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let text = data.get("text").and_then(|v| v.as_str()).unwrap_or("");
    if text.trim().is_empty() {
        return fail_json(StatusCode::BAD_REQUEST, "配置内容为空");
    }
    if text.len() > 4 << 20 {
        return fail_json(StatusCode::BAD_REQUEST, "配置内容过大");
    }
    let Some(path) = profiles::profile_path(&st, &id) else {
        return fail_json(StatusCode::BAD_REQUEST, "非法配置 ID");
    };
    if !path.is_file() {
        return fail_json(StatusCode::NOT_FOUND, "配置不存在");
    }
    // The raw editor may receive a native sing-box config. The stored profile
    // is mihomo YAML (the source of truth for both cores), so translate it
    // back first and let the existing validate / preflight / derive / write
    // chain operate on that YAML. Non-JSON input is untouched.
    let trimmed = text.trim();
    let converted = if trimmed.starts_with('{')
        && serde_json::from_str::<Value>(trimmed)
            .map(|v| v.get("outbounds").and_then(|o| o.as_array()).is_some())
            .unwrap_or(false)
    {
        match crate::singbox::to_clash_yaml(trimmed) {
            Ok(yaml) => Some(yaml),
            Err(err) => {
                return fail_json(
                    StatusCode::BAD_REQUEST,
                    &format!("sing-box JSON 转换失败: {err}"),
                )
            }
        }
    } else {
        None
    };
    let text = converted.as_deref().unwrap_or(text);
    let check = crate::mixin::validate_payload(text);
    if !check["ok"].as_bool().unwrap_or(false) {
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"error": "配置校验失败", "detail": check})),
        )
            .into_response();
    }
    // Core-level preflight before touching the stored profile. The structural
    // validator above only checks ports/names/references, not mihomo's schema.
    let candidate = st.profiles_dir().join(format!(".{}.candidate", id));
    if let Err(err) = crate::config::write_atomic(&candidate, text.as_bytes()) {
        return fail_json(StatusCode::INTERNAL_SERVER_ERROR, &err);
    }
    if let Err(err) = crate::preflight::validate_config(candidate.clone()).await {
        let _ = std::fs::remove_file(&candidate);
        // The core's stderr can carry the whole failing node block (server,
        // port, password) and provider URLs — redact before it reaches the UI.
        let detail = crate::ctrl::redact_error(&err);
        let detail: String = detail.chars().take(2000).collect();
        return (
            StatusCode::BAD_REQUEST,
            axum::Json(json!({"error": "配置预检失败", "detail": detail})),
        )
            .into_response();
    }
    // The raw editor owns both artifacts: a profile whose YAML changed but
    // whose native sing-box file stayed stale would silently switch back.
    let singbox_json = match profiles::singbox_for_profile_async(&st, text).await {
        Ok(json) => json,
        Err(err) => {
            let _ = std::fs::remove_file(&candidate);
            return fail_json(StatusCode::BAD_REQUEST, &err);
        }
    };
    // Keep the previous body recoverable before overwriting.
    if let Ok(previous) = std::fs::read(&path) {
        let backup = st.profiles_dir().join(format!("{}.yaml.bak", id));
        let _ = crate::config::write_atomic(&backup, &previous);
    }
    if let Err(err) = std::fs::rename(&candidate, &path) {
        let _ = std::fs::remove_file(&candidate);
        return fail_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("写入配置失败: {err}"),
        );
    }
    if let Some(sb_path) = profiles::profile_singbox_path(&st, &id) {
        if let Err(err) = crate::config::write_atomic(&sb_path, singbox_json.as_bytes()) {
            return fail_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                &format!("写入 sing-box 配置失败: {err}"),
            );
        }
    }
    let active = crate::profiles::load_profiles(&st)
        .iter()
        .any(|item| item.id == id && item.active);
    if active {
        let st_bg = st.clone();
        let id_bg = id.clone();
        let handle = st.tasks.begin("profile.apply", "应用编辑后的配置", None);
        let task_id = handle.id().to_string();
        tokio::spawn(async move {
            match crate::profiles::apply_profile(&st_bg, &id_bg).await {
                Ok(()) => {
                    st_bg.bus.publish(
                        "profiles",
                        "profiles.changed",
                        crate::profiles::list_payload(&st_bg),
                    );
                    crate::loops::refresh_snapshot(&st_bg).await;
                    handle.succeed(json!({"id": id_bg}));
                }
                Err(err) => handle.fail(&err),
            }
        });
        return accepted(task_id);
    }
    st.bus.publish(
        "profiles",
        "profiles.changed",
        crate::profiles::list_payload(&st),
    );
    ok_json(json!({"ok": true, "id": id, "applied": false}))
}

// ------------------------------------------------------------- backup / restore

pub async fn backup_list(State(st): State<Arc<AppState>>) -> Response {
    ok_json(crate::backup::list(&st))
}

/// POST /backup {label?} → creates a snapshot of the whitelisted data files.
pub async fn backup_create(State(st): State<Arc<AppState>>, body: Bytes) -> Response {
    let data = if body.is_empty() {
        json!({})
    } else {
        match body_json(&body).await {
            Ok(v) => v,
            Err(resp) => return resp,
        }
    };
    let label = data
        .get("label")
        .and_then(|v| v.as_str())
        .unwrap_or("manual");
    match crate::backup::snapshot(&st, label, "") {
        Ok(meta) => {
            st.bus.publish("system", "backup.created", meta.clone());
            ok_json(json!({"ok": true, "snapshot": meta}))
        }
        Err(err) => fail_json(StatusCode::BAD_REQUEST, &err),
    }
}

/// GET /backup/download/{name} → the stored snapshot as a gzip tarball.
pub async fn backup_download(
    State(st): State<Arc<AppState>>,
    Path(name): Path<String>,
) -> Response {
    match crate::backup::read_snapshot(&st, &name) {
        Ok(bytes) => {
            // Snapshot names are program-generated, but the path segment is
            // user-controlled: strip quotes/CR/LF so the header cannot be
            // broken out of or split.
            let safe_name = name.replace(['"', '\r', '\n'], "");
            (
                [
                    (axum::http::header::CACHE_CONTROL, "no-store"),
                    (axum::http::header::CONTENT_TYPE, "application/gzip"),
                    (
                        axum::http::header::CONTENT_DISPOSITION,
                        &format!("attachment; filename=\"{}\"", safe_name),
                    ),
                ],
                bytes,
            )
                .into_response()
        }
        Err(err) => fail_json(StatusCode::NOT_FOUND, &err),
    }
}

/// POST /backup/restore {name} → restore a stored snapshot (background task).
pub async fn backup_restore_snapshot(State(st): State<Arc<AppState>>, body: Bytes) -> Response {
    let data = match body_json(&body).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let name = data.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let bytes = match crate::backup::read_snapshot(&st, name) {
        Ok(bytes) => bytes,
        Err(err) => return fail_json(StatusCode::NOT_FOUND, &err),
    };
    restore_task(st, bytes)
}

/// POST /backup/upload → raw gzip tarball body; validated then restored.
pub async fn backup_upload(State(st): State<Arc<AppState>>, body: Bytes) -> Response {
    if body.is_empty() || body.len() > crate::backup::MAX_TOTAL_BYTES {
        return fail_json(StatusCode::BAD_REQUEST, "备份内容为空或过大");
    }
    restore_task(st, body.to_vec())
}

fn restore_task(st: Arc<AppState>, bytes: Vec<u8>) -> Response {
    // Validate synchronously so a bad archive fails fast with a useful error.
    if let Err(err) = crate::backup::unpack(&bytes) {
        return fail_json(StatusCode::BAD_REQUEST, &err);
    }
    let handle = st.tasks.begin("backup.restore", "恢复配置", None);
    let task_id = handle.id().to_string();
    handle.progress(10.0, "校验备份");
    tokio::spawn(async move {
        match crate::backup::restore(&st, &bytes) {
            Ok(result) => {
                handle.progress(60.0, "重载内核");
                crate::profiles::reload_core(&st).await;
                st.bus.publish(
                    "profiles",
                    "profiles.changed",
                    crate::profiles::list_payload(&st),
                );
                crate::loops::refresh_snapshot(&st).await;
                handle.succeed(result);
            }
            Err(err) => handle.fail(&err),
        }
    });
    accepted(task_id)
}

pub async fn backup_delete(State(st): State<Arc<AppState>>, Path(name): Path<String>) -> Response {
    match crate::backup::delete(&st, &name) {
        Ok(()) => {
            st.bus
                .publish("system", "backup.deleted", json!({"name": name}));
            ok_json(json!({"ok": true}))
        }
        Err(err) => fail_json(StatusCode::NOT_FOUND, &err),
    }
}

#[cfg(test)]
mod mirror_tests {
    use super::*;

    #[test]
    fn accepts_https_http_and_self_hosted_mirrors() {
        for value in [
            "https://ghfast.top/",
            "http://192.168.1.10:8080/mirror/",
            "https://mirror.example.net/a/b",
            "",
        ] {
            assert!(validate_mirror(value).is_ok(), "{value}");
        }
    }

    #[test]
    fn rejects_host_poisoning_and_traversal() {
        for value in [
            "https://github.com@evil.com/",
            "https://user:pass@mirror.example/",
            "ftp://mirror.example/",
            "https:///missing-host",
            "https://mirror.example:99999/",
            "https://mirror.example/../",
            "https://mirror.example/%2e%2e/",
            "https://mirror.example/?token=abc",
            "https://mirror.example/#frag",
            "https://mirror.example/\r\nX: 1",
            "https://mirror.example/ has space",
            "https://[bad-ipv6]/",
        ] {
            assert!(validate_mirror(value).is_err(), "{value}");
        }
    }
}

#[cfg(test)]
mod switch_drain_tests {
    use super::*;

    #[test]
    fn dns_switch_drain_covers_doh_roundtrip_without_stalling_switch() {
        let d = dns_switch_drain();
        assert!(d >= Duration::from_millis(250), "drain too short for DoH");
        assert!(d <= Duration::from_millis(600), "drain stalls node switch");
        assert_eq!(d.as_millis(), DNS_SWITCH_DRAIN_MS as u128);
    }
}

#[cfg(test)]
mod proxy_tests {
    use super::*;

    fn fixture() -> serde_json::Map<String, Value> {
        json!({
            "节点选择": {"type": "Selector", "now": "自动选择", "all": ["自动选择", "香港 01", "日本 02"]},
            "自动选择": {"type": "URLTest", "now": "香港 01", "all": ["香港 01", "日本 02"]},
            "香港 01": {"type": "Vmess", "history": [{"delay": 42}]},
            "日本 02": {"type": "Trojan", "history": [{"delay": 0}]},
            "直连": {"type": "Direct"}
        })
        .as_object()
        .unwrap()
        .clone()
    }

    #[test]
    fn keeps_group_order_and_marks_selectable() {
        let payload = build_proxies(&fixture());
        let groups = payload["groups"].as_array().unwrap();
        let names: Vec<&str> = groups.iter().map(|g| g["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["节点选择", "自动选择"]);
        assert_eq!(groups[0]["selectable"], true);
        assert_eq!(groups[1]["selectable"], false);
        assert_eq!(groups[0]["count"], 3);
    }

    #[test]
    fn nodes_carry_membership_and_primary_selector() {
        let payload = build_proxies(&fixture());
        let nodes = payload["nodes"].as_array().unwrap();
        let hk = nodes.iter().find(|n| n["name"] == "香港 01").unwrap();
        assert_eq!(hk["group"], "节点选择");
        assert_eq!(hk["groups"].as_array().unwrap().len(), 2);
        assert_eq!(hk["selectable"], true);
        assert_eq!(hk["delay"], 42);
        assert_eq!(hk["tested"], true);

        let jp = nodes.iter().find(|n| n["name"] == "日本 02").unwrap();
        assert_eq!(jp["delay"], 0);
        assert_eq!(
            jp["tested"], true,
            "measured timeout must not look untested"
        );

        let auto = nodes.iter().find(|n| n["name"] == "自动选择").unwrap();
        assert_eq!(auto["isGroup"], true);
        assert_eq!(auto["group"], "节点选择");
        // Duplicate membership must not repeat the same group name.
        assert_eq!(auto["groups"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn selector_resolution_prefers_manual_groups() {
        let map = fixture();
        assert_eq!(
            resolve_selector(&map, "节点选择", "日本 02").unwrap(),
            ("节点选择".to_string(), false)
        );
        // Addressing an auto group still resolves to a selector.
        assert_eq!(
            resolve_selector(&map, "自动选择", "日本 02").unwrap(),
            ("节点选择".to_string(), true)
        );
        // Membership is validated, not assumed.
        assert!(resolve_selector(&map, "节点选择", "香港 01").is_ok());
        assert!(resolve_selector(&map, "节点选择", "直连").is_err());
        assert!(resolve_selector(&map, "自动选择", "香港 01").is_ok());
        // A stale or omitted group never blocks selection by node name.
        assert_eq!(
            resolve_selector(&map, "不存在", "香港 01").unwrap(),
            ("节点选择".to_string(), true)
        );
        assert_eq!(
            resolve_selector(&map, "", "香港 01").unwrap(),
            ("节点选择".to_string(), true)
        );
        assert!(resolve_selector(&map, "不存在", "不存在的节点").is_err());
    }

    #[test]
    fn server_family_and_host_are_parsed() {
        // ipv6-prefer subscriptions surface a bare IPv6 literal; the UI uses
        // this to explain a timeout as an IPv6-egress problem.
        assert_eq!(server_family("2406:db8::1"), "ipv6");
        assert_eq!(server_family("[2001:db8::1]:443"), "ipv6");
        assert_eq!(server_family("203.0.113.9"), "ipv4");
        assert_eq!(server_family("203.0.113.9:8388"), "ipv4");
        assert_eq!(server_family("node.example.net"), "domain");
        assert_eq!(server_family(""), "none");
        // Host extraction strips ports/wrappers but never invents userinfo.
        assert_eq!(server_host("[2001:db8::1]:443"), "2001:db8::1");
        assert_eq!(server_host("203.0.113.9:8388"), "203.0.113.9");
        assert_eq!(server_host("node.example.net"), "node.example.net");
    }

    #[test]
    fn node_payload_carries_address_family() {
        let map = json!({
            "选择": {"type": "Selector", "now": "v6", "all": ["v6", "v4"]},
            "v6": {"type": "Vmess", "server": "2001:db8::1", "history": []},
            "v4": {"type": "Vmess", "server": "203.0.113.9", "history": []}
        })
        .as_object().unwrap().clone();
        let payload = build_proxies(&map);
        let nodes = payload["nodes"].as_array().unwrap();
        let v6 = nodes.iter().find(|n| n["name"] == "v6").unwrap();
        assert_eq!(v6["serverFamily"], "ipv6");
        assert_eq!(v6["serverHost"], "2001:db8::1");
        let v4 = nodes.iter().find(|n| n["name"] == "v4").unwrap();
        assert_eq!(v4["serverFamily"], "ipv4");
    }

    #[test]
    fn stale_subscription_selection_is_detected_and_recognisable() {
        // Reproduces the field case: a pending pick saved under the old
        // subscription ("old-group" / "old-node") is replayed after switching
        // to a plan with entirely different policy-group and node names.
        // Synthetic names are used on purpose: no real subscription data.
        let new_plan = json!({
            "new-group": {"type": "Selector", "now": "new-node-1",
                          "all": ["new-node-1", "new-node-2"]},
            "new-node-1": {"type": "Vmess", "history": []},
            "new-node-2": {"type": "Vmess", "history": []}
        })
        .as_object()
        .unwrap()
        .clone();

        let err = resolve_selector(&new_plan, "old-group", "old-node").unwrap_err();
        assert!(
            is_stale_pending_error(&err),
            "missing group after a subscription switch must be treated as stale: {err}"
        );

        // A node missing from the new plan is also stale.
        let err_member = resolve_selector(&new_plan, "new-group", "GONE").unwrap_err();
        assert!(is_stale_pending_error(&err_member), "{err_member}");

        // Genuine controller/network failures must never be classified stale,
        // otherwise a transient outage would silently drop the user's pick.
        assert!(!is_stale_pending_error("controller connection refused"));
        assert!(!is_stale_pending_error("failed to apply pending node: dial tcp 127.0.0.1:9097"));
        assert!(!is_stale_pending_error("controller returned an unexpected /proxies payload"));

        // The valid choice in the new plan still resolves normally.
        assert_eq!(
            resolve_selector(&new_plan, "new-group", "new-node-1").unwrap(),
            ("new-group".to_string(), false)
        );
    }

    #[test]
    fn auto_only_nodes_are_rejected_with_reason() {
        let map = json!({
            "自动选择": {"type": "URLTest", "now": "A", "all": ["A"]},
            "A": {"type": "Vless", "history": []}
        })
        .as_object()
        .unwrap()
        .clone();
        let err = resolve_selector(&map, "自动选择", "A").unwrap_err();
        assert!(err.contains("无法手动切换"), "{}", err);
        let payload = build_proxies(&map);
        assert_eq!(payload["nodes"][0]["selectable"], false);
        assert_eq!(payload["nodes"][0]["tested"], false);
    }

    #[test]
    fn global_is_never_the_primary_target() {
        // Controller order puts GLOBAL first, exactly like mihomo does. The
        // node's primary group used to become GLOBAL, so manual clicks in the
        // "全部" view switched a group that rule mode never reads.
        let map = json!({
            "GLOBAL": {"type": "Selector", "now": "香港 01", "all": ["自动选择", "香港 01", "日本 02"]},
            "自动选择": {"type": "URLTest", "now": "香港 01", "all": ["香港 01", "日本 02"]},
            "节点选择": {"type": "Selector", "now": "自动选择", "all": ["自动选择", "香港 01", "日本 02"]},
            "香港 01": {"type": "Vmess", "history": [{"delay": 40}]},
            "日本 02": {"type": "Trojan", "history": [{"delay": 50}]}
        })
        .as_object()
        .unwrap()
        .clone();

        let payload = build_proxies(&map);
        let nodes = payload["nodes"].as_array().unwrap();
        let hk = nodes.iter().find(|n| n["name"] == "香港 01").unwrap();
        assert_eq!(
            hk["group"], "节点选择",
            "GLOBAL must not win the primary-group election"
        );
        assert_eq!(hk["groups"].as_array().unwrap().len(), 3);

        // Resolving an auto group prefers the routing selector over GLOBAL.
        assert_eq!(
            resolve_selector(&map, "自动选择", "日本 02").unwrap(),
            ("节点选择".to_string(), true)
        );
        // Explicitly addressing GLOBAL still works (mode: global).
        assert_eq!(
            resolve_selector(&map, "GLOBAL", "日本 02").unwrap(),
            ("GLOBAL".to_string(), false)
        );

        // The dashboard summary drops the synthetic group.
        let summary = groups_summary_from(&json!({"proxies": map}));
        assert_eq!(summary["count"], 2);
    }

    #[test]
    fn account_info_placeholders_are_not_nodes() {
        let map = json!({
            "节点选择": {
                "type": "Selector",
                "now": "香港 01",
                "all": ["香港 01", "剩余流量：80% 100GB", "过期时间：2026-12-18"]
            },
            "香港 01": {"type": "Vmess"},
            "剩余流量：80% 100GB": {"type": "Shadowsocks"},
            "过期时间：2026-12-18": {"type": "Shadowsocks"}
        })
        .as_object()
        .unwrap()
        .clone();
        let payload = build_proxies(&map);
        assert_eq!(payload["groups"][0]["count"], 1);
        let names: Vec<&str> = payload["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|node| node["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["香港 01"]);
    }

    #[tokio::test]
    async fn static_files_cannot_escape_the_ui_root() {
        let dir = std::env::temp_dir().join(format!("flclash-ui-{}", crate::events::now_millis()));
        std::fs::create_dir_all(dir.join("css")).unwrap();
        std::fs::write(dir.join("css/app.css"), "body{}").unwrap();
        let st = AppState::new(
            "127.0.0.1:9".into(),
            dir.to_string_lossy().to_string(),
            dir.to_string_lossy().to_string(),
            "/bin/true".into(),
            None,
        );
        assert_eq!(
            serve_file(&st, "css/app.css").await.status(),
            StatusCode::OK
        );
        // axum percent-decodes the wildcard capture, so an absolute path
        // (`%2Fetc%2Fpasswd`) used to replace the UI root entirely.
        assert_eq!(
            serve_file(&st, "/etc/passwd").await.status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            serve_file(&st, "../../etc/passwd").await.status(),
            StatusCode::NOT_FOUND
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}

// --------------------------------------------------------------- probe engine

pub async fn probe_capabilities(State(st): State<Arc<AppState>>) -> Response {
    let info = crate::probe::detect(&st).await;
    let mut caps = crate::probe::capabilities();
    caps.notes.push(format!(
        "API {} · epoch {} · {}",
        if info.api_version.is_empty() {
            "未知"
        } else {
            &info.api_version
        },
        info.epoch,
        if info.running {
            "运行中"
        } else {
            "不可达"
        }
    ));
    ok_json(json!({
        "kernel": info,
        "capabilities": caps,
        "active": st.probe.active_tasks(),
    }))
}

pub async fn probe_batch(State(st): State<Arc<AppState>>, body: Bytes) -> Response {
    let data = if body.is_empty() {
        json!({})
    } else {
        match body_json(&body).await {
            Ok(value) => value,
            Err(resp) => return resp,
        }
    };
    let request = match serde_json::from_value::<crate::probe::BatchRequest>(data) {
        Ok(value) => value,
        Err(err) => return fail_json(StatusCode::BAD_REQUEST, &format!("参数错误: {err}")),
    };
    match st.probe.start(&st, request).await {
        Ok(value) => ok_json(value),
        Err(err) => fail_json(
            if err.code == "concurrency_limit" {
                StatusCode::CONFLICT
            } else {
                StatusCode::BAD_REQUEST
            },
            &err.message,
        ),
    }
}

pub async fn probe_cancel(State(st): State<Arc<AppState>>, body: Bytes) -> Response {
    let task_id = if body.is_empty() {
        None
    } else {
        serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| v.get("taskId").and_then(|v| v.as_str()).map(str::to_string))
    };
    match st.probe.cancel(task_id.as_deref()) {
        Ok(count) => ok_json(json!({"ok": true, "cancelled": count})),
        Err(err) => fail_json(StatusCode::BAD_REQUEST, &err),
    }
}

pub async fn probe_direct(body: Bytes) -> Response {
    let request = if body.is_empty() {
        crate::probe::net::DirectRequest {
            target: String::new(),
            mode: String::new(),
            timeout_ms: None,
            dns_server: String::new(),
            qtype: String::new(),
            download_limit: None,
            follow_redirects: None,
        }
    } else {
        match serde_json::from_slice(&body) {
            Ok(value) => value,
            Err(err) => return fail_json(StatusCode::BAD_REQUEST, &format!("参数错误: {err}")),
        }
    };
    match serde_json::to_value(crate::probe::net::direct(request).await) {
        Ok(value) => ok_json(value),
        Err(err) => fail_json(StatusCode::INTERNAL_SERVER_ERROR, &err.to_string()),
    }
}

// ------------------------------------------------------ client: allow_insecure

/// 全局「允许不安全连接」（UCI `main.allow_insecure`）。
/// YAML 题目/机场节点的 skip-cert-verify 仍按节点生效，这里只是全局兜底。
#[derive(serde::Deserialize)]
pub struct AllowInsecureBody {
    #[serde(default)]
    pub allow_insecure: bool,
}

fn allow_insecure_raw() -> String {
    crate::uci::Uci::load(std::path::Path::new("/etc/config/flclash"))
        .get("main", "allow_insecure")
        .unwrap_or_default()
}

pub async fn get_allow_insecure() -> Response {
    let raw = allow_insecure_raw();
    let enabled = matches!(raw.trim(), "1" | "true" | "yes" | "on");
    ok_json(json!({"allow_insecure": enabled, "raw": raw}))
}

pub async fn put_allow_insecure(Json(body): Json<AllowInsecureBody>) -> Response {
    let value = if body.allow_insecure { "1" } else { "0" };
    let set = std::process::Command::new("uci")
        .args(["set", &format!("flclash.main.allow_insecure={value}")])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let committed = set
        && std::process::Command::new("uci")
            .args(["commit", "flclash"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    if committed {
        ok_json(json!({"allow_insecure": body.allow_insecure}))
    } else {
        fail_json(StatusCode::INTERNAL_SERVER_ERROR, "写入 UCI 失败")
    }
}
