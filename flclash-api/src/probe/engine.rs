//! Bounded asynchronous batch scheduler.
//!
//! One task owns one kernel generation. A kernel switch bumps the epoch and
//! cancels every token; a late adapter answer is discarded instead of being
//! written into the new kernel's node list. The scheduler never creates an
//! unbounded number of futures: `Semaphore` + `JoinSet` cap both concurrency
//! and retained results.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::events::EventBus;
use crate::probe::kernel::{Adapter, ProbeContext};
use crate::probe::types::{
    summarize, KernelInfo, ProbeError, ProbeOptions, ProbeResult, UnifiedNode,
};
use crate::state::AppState;
use crate::tasks::{TaskHandle, TaskManager};

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchRequest {
    #[serde(default)]
    pub group: String,
    #[serde(default)]
    pub nodes: Vec<String>,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub concurrency: Option<usize>,
    #[serde(default)]
    pub label: String,
}

struct Active {
    task_id: String,
    key: String,
    token: CancellationToken,
    started_at: i64,
    kernel: String,
    epoch: u64,
}

#[derive(Clone)]
pub struct ProbeEngine {
    controller: String,
    secret: Option<String>,
    data_dir: std::path::PathBuf,
    bus: EventBus,
    tasks: TaskManager,
    epoch: Arc<AtomicU64>,
    active: Arc<Mutex<HashMap<String, Active>>>,
}

fn auto_concurrency() -> usize {
    let mem_kb = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|text| {
            text.lines()
                .find(|line| line.starts_with("MemTotal:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|value| value.parse::<u64>().ok())
        })
        .unwrap_or(512 * 1024);
    if mem_kb < 128 * 1024 {
        4
    } else if mem_kb < 512 * 1024 {
        6
    } else {
        8
    }
}

impl ProbeEngine {
    pub fn new(
        controller: String,
        secret: Option<String>,
        data_dir: std::path::PathBuf,
        bus: EventBus,
        tasks: TaskManager,
    ) -> Self {
        Self {
            controller,
            secret,
            data_dir,
            bus,
            tasks,
            epoch: Arc::new(AtomicU64::new(1)),
            active: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    pub fn active_tasks(&self) -> Vec<Value> {
        self.active
            .lock()
            .map(|active| {
                active
                    .values()
                    .map(|item| {
                        json!({
                            "taskId": item.task_id,
                            "kernel": item.kernel,
                            "epoch": item.epoch,
                            "startedAt": item.started_at,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Starts a batch and returns its task id. Only one batch is allowed at a
    /// time: duplicate clicks reuse the in-flight task instead of multiplying
    /// controller load.
    pub async fn start(&self, st: &AppState, request: BatchRequest) -> Result<Value, ProbeError> {
        let ctx = ProbeContext::from_state(st);
        let (adapter, info) = Adapter::new(st).await?;
        let nodes = adapter.nodes(&ctx, request.group.trim()).await?;
        let selected: Vec<UnifiedNode> = if request.nodes.is_empty() {
            nodes
        } else {
            let wanted: std::collections::HashSet<&str> =
                request.nodes.iter().map(String::as_str).collect();
            let found: Vec<UnifiedNode> = nodes
                .into_iter()
                .filter(|node| wanted.contains(node.name.as_str()))
                .collect();
            if found.is_empty() {
                return Err(ProbeError::new(
                    "node_not_found",
                    "nodes",
                    "指定的节点不在当前策略组",
                ));
            }
            found
        };
        let mode = ProbeOptions::default().mode;
        let mode = if request.mode.trim().is_empty() {
            mode
        } else {
            request.mode.trim().to_string()
        };
        if !matches!(
            mode.as_str(),
            "native" | "http" | "https" | "tcp" | "tls" | "dns" | "icmp"
        ) {
            return Err(ProbeError::new(
                "unsupported",
                "request",
                format!("不支持的测试模式: {mode}"),
            ));
        }
        if matches!(mode.as_str(), "tcp" | "tls" | "dns" | "icmp") {
            return Err(ProbeError::new(
                "unsupported",
                "request",
                "该模式需要直连目标，请使用 /probe/direct；节点批量测速目前仅支持内核原生代理测试",
            ));
        }
        let config_concurrency = crate::config::uci_get_cached("flclash.probe.concurrency")
            .parse::<usize>()
            .ok()
            .unwrap_or_else(|| auto_concurrency())
            .clamp(1, 16);
        let config_timeout = crate::config::uci_get_cached("flclash.probe.timeout_ms")
            .parse::<u64>()
            .ok()
            .unwrap_or(5000)
            .clamp(500, 30_000);
        let config_url = crate::config::uci_get_cached("flclash.probe.url");
        let options = ProbeOptions {
            mode,
            url: if request.url.trim().is_empty() {
                if config_url.trim().is_empty() {
                    ProbeOptions::default().url
                } else {
                    config_url
                }
            } else {
                request.url.trim().to_string()
            },
            timeout_ms: request
                .timeout_ms
                .unwrap_or(config_timeout)
                .clamp(500, 30_000),
            concurrency: request
                .concurrency
                .unwrap_or(config_concurrency)
                .clamp(1, 16)
                .min(selected.len().max(1)),
            ..ProbeOptions::default()
        };

        let key = format!(
            "{}|{}|{}|{}",
            info.kind,
            request.group.trim(),
            selected
                .iter()
                .map(|n| n.id.as_str())
                .collect::<Vec<_>>()
                .join(","),
            options.url
        );
        {
            let active = self
                .active
                .lock()
                .map_err(|_| ProbeError::new("internal_error", "scheduler", "测速任务锁不可用"))?;
            if let Some(item) = active.values().find(|item| item.key == key) {
                return Ok(json!({
                    "taskId": item.task_id,
                    "reused": true,
                    "total": selected.len(),
                    "kernel": info.kind,
                }));
            }
            if !active.is_empty() {
                return Err(ProbeError::new(
                    "concurrency_limit",
                    "scheduler",
                    "已有测速任务正在运行，请先取消",
                ));
            }
        }

        let task = self.tasks.begin(
            "probe.batch",
            if request.label.trim().is_empty() {
                "节点批量测速"
            } else {
                request.label.trim()
            },
            None,
        );
        let task_id = task.id().to_string();
        let total_nodes = selected.len();
        let kernel_name = info.kind.clone();
        let task_id_for_job = task_id.clone();
        let token = CancellationToken::new();
        let epoch = self.epoch();
        {
            let mut active = self
                .active
                .lock()
                .map_err(|_| ProbeError::new("internal_error", "scheduler", "测速任务锁不可用"))?;
            active.insert(
                task_id.clone(),
                Active {
                    task_id: task_id.clone(),
                    key,
                    token: token.clone(),
                    started_at: crate::events::now_millis(),
                    kernel: info.kind.clone(),
                    epoch,
                },
            );
        }

        let engine = self.clone();
        let ctx = ProbeContext {
            controller: self.controller.clone(),
            secret: self.secret.clone(),
            data_dir: self.data_dir.clone(),
        };
        let adapter = Arc::new(adapter);
        let nodes = selected;
        let options_for_job = options.clone();
        let task_for_job = task;
        tokio::spawn(async move {
            engine
                .run_batch(
                    task_id_for_job,
                    task_for_job,
                    adapter,
                    ctx,
                    info,
                    nodes,
                    options_for_job,
                    token,
                    epoch,
                )
                .await;
        });
        Ok(json!({
            "taskId": task_id,
            "reused": false,
            "total": total_nodes,
            "kernel": kernel_name,
        }))
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_batch(
        &self,
        task_id: String,
        task: TaskHandle,
        adapter: Arc<Adapter>,
        ctx: ProbeContext,
        info: KernelInfo,
        nodes: Vec<UnifiedNode>,
        options: ProbeOptions,
        token: CancellationToken,
        epoch: u64,
    ) {
        let total = nodes.len();
        let concurrency = options.concurrency;
        let semaphore = Arc::new(Semaphore::new(concurrency));
        let mut set = JoinSet::new();
        let mut results: Vec<ProbeResult> = Vec::with_capacity(total);
        let mut completed = 0usize;
        let mut cancelled = false;

        for node in nodes {
            if token.is_cancelled() || self.epoch() != epoch {
                cancelled = true;
                break;
            }
            let semaphore = semaphore.clone();
            let adapter = adapter.clone();
            let info = info.clone();
            let options = options.clone();
            let ctx = ctx.clone();
            let task_id = task_id.clone();
            let token = token.clone();
            let epoch = epoch;
            let engine = self.clone();
            let queue_timeout = Duration::from_millis(options.timeout_ms.max(500));
            set.spawn(async move {
                let _permit = match tokio::time::timeout(queue_timeout, semaphore.acquire_owned())
                    .await
                {
                    Ok(Ok(permit)) => permit,
                    Ok(Err(_)) => {
                        return Some(engine.queue_timeout_result(&task_id, &info, &node, &options));
                    }
                    Err(_) => {
                        return Some(engine.queue_timeout_result(&task_id, &info, &node, &options));
                    }
                };
                if token.is_cancelled() || engine.epoch() != epoch {
                    return Some(engine.cancelled_result(&task_id, &info, &node, &options));
                }
                let probe = adapter.probe_node(&ctx, &task_id, &info, &node, &options);
                tokio::select! {
                    _ = token.cancelled() => {
                        Some(engine.cancelled_result(&task_id, &info, &node, &options))
                    }
                    result = probe => Some(result),
                }
            });
            // Drain completed tasks every few spawns so the JoinSet does not
            // retain every future until the end on a 500-node list.
            if set.len() >= concurrency {
                if let Some(joined) = set.join_next().await {
                    if let Some(result) = joined.ok().flatten() {
                        completed += 1;
                        self.publish_result(&task, total, completed, &result);
                        results.push(result);
                    }
                }
            }
        }
        while let Some(joined) = set.join_next().await {
            if let Some(result) = joined.ok().flatten() {
                completed += 1;
                self.publish_result(&task, total, completed, &result);
                results.push(result);
            }
        }
        if token.is_cancelled() || self.epoch() != epoch {
            cancelled = true;
        }
        let stats = summarize(&results);
        task.succeed(json!({
            "kernel": info.kind,
            "epoch": epoch,
            "total": total,
            "completed": results.len(),
            "cancelled": cancelled,
            "results": results,
            "stats": stats,
        }));
        if let Ok(mut active) = self.active.lock() {
            active.remove(&task_id);
        }
    }

    fn queue_timeout_result(
        &self,
        task_id: &str,
        info: &KernelInfo,
        node: &UnifiedNode,
        options: &ProbeOptions,
    ) -> ProbeResult {
        let mut result = ProbeResult::base(task_id, info, node, &options.mode);
        result.error = Some(ProbeError::new("queue_timeout", "queue", "任务排队超时"));
        result.finish();
        result.status = "timeout".into();
        result
    }

    fn cancelled_result(
        &self,
        task_id: &str,
        info: &KernelInfo,
        node: &UnifiedNode,
        options: &ProbeOptions,
    ) -> ProbeResult {
        let mut result = ProbeResult::base(task_id, info, node, &options.mode);
        result.error = Some(ProbeError::new("cancelled", "scheduler", "测速任务已取消"));
        result.finish();
        result.status = "cancelled".into();
        result
    }

    fn publish_result(
        &self,
        task: &TaskHandle,
        total: usize,
        completed: usize,
        result: &ProbeResult,
    ) {
        let value = result.total_ms.unwrap_or(0) as i64;
        self.bus.publish(
            "proxies",
            "proxy.delay",
            json!({
                "name": result.node_name,
                "value": value,
                "tested": true,
                "kernel": result.kernel,
                "nodeId": result.node_id,
                "taskId": result.task_id,
            }),
        );
        let progress = if total == 0 {
            100.0
        } else {
            completed as f64 / total as f64 * 100.0
        };
        task.progress(progress, &format!("{completed}/{total}"));
    }

    pub fn cancel(&self, task_id: Option<&str>) -> Result<usize, String> {
        let active = self
            .active
            .lock()
            .map_err(|_| "测速任务锁不可用".to_string())?;
        let mut count = 0usize;
        for (id, item) in active.iter() {
            if task_id.map_or(true, |wanted| wanted == id) {
                item.token.cancel();
                count += 1;
            }
        }
        if count == 0 {
            return Err("没有正在运行的测速任务".into());
        }
        Ok(count)
    }

    /// Cancels every in-flight task and invalidates late answers. Called by
    /// every core switch/restart, not only by the switch endpoint.
    pub fn begin_kernel_switch(&self) {
        self.epoch.fetch_add(1, Ordering::SeqCst);
        if let Ok(active) = self.active.lock() {
            for item in active.values() {
                item.token.cancel();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_defaults_are_bounded() {
        let req = BatchRequest::default();
        assert!(req.group.is_empty());
        assert_eq!(ProbeOptions::default().concurrency, 8);
        assert!(ProbeOptions::default().timeout_ms <= 30_000);
    }

    #[test]
    fn active_list_is_empty_by_default() {
        let bus = EventBus::new();
        let tasks = TaskManager::new(bus.clone());
        let engine = ProbeEngine::new(
            "127.0.0.1:9097".into(),
            None,
            std::path::PathBuf::from("/tmp"),
            bus,
            tasks,
        );
        assert!(engine.active_tasks().is_empty());
        assert_eq!(engine.epoch(), 1);
    }
}
