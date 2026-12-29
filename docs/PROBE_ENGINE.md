# Rust 原生异步探针引擎

> 对应代码：`flclash-api/src/probe/`。仅服务 `sing-box` 内核；节点延迟、批量测速与直连诊断共用一套调度、任务上下文与错误模型。

[设计目标](#1-设计目标) · [架构与调度](#2-架构) · [能力矩阵](#3-能力矩阵) · [直连诊断](#4-直连测试语义) · [API 参考](#5-api) · [已知限制](#6-已知限制)

---

## 1. 设计目标

早期 WebUI 测速直接调用 `/proxies/{name}/delay` 透传给 sing-box 控制器，存在并发无上限、无统一取消与任务进度、控制器 keep-alive 长连接下读取超时误判、失败原因被压成单一 `timeout`、代理链路与直连故障无法区分等问题。

原生探针引擎把测速收敛到后端统一调度：**有界并发、可取消、按内核代际隔离结果，并保留分阶段的结构化错误**。

## 2. 架构

```text
GET  /flclash/api/probe/capabilities
POST /flclash/api/probe/batch · /probe/cancel · /probe/direct
        │
        ▼
ProbeEngine（AppState 单实例）
  ├── epoch（内核代际栅栏）+ CancellationToken（整批/单任务取消）
  ├── Semaphore（并发上限）+ JoinSet（有界批量调度，边完成边回收）
  ├── TaskManager / EventBus（任务进度与 proxy.delay 事件）
  ├── Adapter → sing-box Clash API（默认 127.0.0.1:9097）
  │     ├── GET /version               → 内核识别与可用性
  │     ├── GET /proxies               → UnifiedNode 列表
  │     └── GET /proxies/{name}/delay  → 代理链路延迟
  └── net::direct（直连 TCP / TLS / HTTP(S) / DNS / ICMP）
        │
        ▼
ProbeResult → 统计 → EventBus `proxy.delay` → WebUI 代理卡片 / LuCI 状态视图
```

模块文件：

| 文件 | 职责 |
| --- | --- |
| `mod.rs` | 模块声明与对外导出（`ProbeEngine` / `BatchRequest` / `detect` / `capabilities`） |
| `engine.rs` | `ProbeEngine`、`BatchRequest`、批量调度、epoch 与取消 |
| `kernel.rs` | `detect` / `capabilities` / `Adapter`，与 sing-box 控制器交互 |
| `node.rs` | 节点身份指纹（FNV-1a 64）与回退 ID |
| `net.rs` | 直连诊断传输层（TCP / TLS / HTTP(S) / DNS / ICMP）与 `DirectRequest` |
| `types.rs` | `UnifiedNode`、`ProbeOptions`、`ProbeResult`、`ProbeError` 等统一模型 |

### 2.1 调度与生命周期

- **单批互斥**：同一时刻只允许一个批量任务在跑。批次唯一键为 `kernel | group | 选中节点 ID 列表 | url`：相同键重复提交复用原任务并返回 `{ taskId, reused: true, total, kernel }`；不同键在已有任务未结束时提交会返回 `concurrency_limit` 错误（`stage: "scheduler"`，提示先取消），不叠加控制器负载。
- **有界并发**：优先级为「请求参数 `concurrency` > UCI `flclash.probe.concurrency` > 按 `/proc/meminfo` 自动推导」。自动推导规则：内存 `<128 MB` → `4`、`<512 MB` → `6`、其余或读取失败 → `8`。最终统一 `clamp(1, 16)` 且不超过本次选中节点数，由 `Semaphore` 限流、`JoinSet` 完成一个回收一个。
- **超时有界**：`timeoutMs` 取「请求参数 > UCI `flclash.probe.timeout_ms`（默认 5000）」，最终夹取到 `500–30000ms`。
- **代际隔离**：`begin_kernel_switch()` 递增 `epoch` 并取消所有 token；晚到的旧内核任务结果因 epoch 不匹配被丢弃，不写入新内核节点视图。
- **取消**：`POST /probe/cancel` 按任务 ID 取消并返回被取消的批次数；已测完的结果保留，不丢失已完成数据。

### 2.2 节点身份（`node.rs`）

sing-box 的 Clash API 不提供稳定 `id`，而节点显示名可能重命名、重排或重名，因此按以下优先级生成 ID：

1. 控制器返回的稳定 `id`（若存在）。
2. 当前激活订阅的 sing-box 配置（由 `profiles::active_singbox_path_for(data_dir)` 定位，即 `/etc/flclash/` 下的激活订阅 `.singbox.json`）中 `outbounds` 条目指纹，格式为 `sing-box:<16位hex>`：对 `(type, tag, server, server_port, uuid/password/psk/auth/token)` 做 FNV-1a 64 哈希（凭据字段只参与哈希计算，不会写入结果原文）。
3. 回退 ID `fallback_id`：格式为 `<kernel>:<16位hex>`，对 `(kernel, name, type)` 计算哈希。
4. 直连诊断目标 ID 形如 `direct:<16位hex>`，对目标字符串计算哈希。

每条 `ProbeResult` 都携带 `kernel` 与 `test_mode` 字段，前端不与其他内核或测试模式的结果混用。

### 2.3 错误模型与结果字段

- `ProbeError` 保留 `code`、`stage`、`message`、`native` 信息：控制器错误脱敏后保留原始上下文，不把 DNS / TCP / TLS / HTTP / 代理失败统一改写成 `timeout`，前端可区分节点不存在、握手失败、上游不可用与网络超时。
- `ProbeResult` 除状态与延迟外，还按需携带 `target`、`resolved_ip`、`dns_ms`、`tcp_ms`、`tls_ms`、`proxy_ms` 等分阶段耗时字段（未产生的阶段不序列化），以及 `nativeResult` 扩展信息（如 HTTP 重定向次数）。

## 3. 能力矩阵

`GET /probe/capabilities` 返回 `KernelCapabilities`（serde 字段为 camelCase）：

| 字段 | 值 | 说明 |
| --- | --- | --- |
| `kernel` | `"sing-box"`（按实际识别） | 内核类型标识 |
| `nodeList` | `true` | 从控制器 `/proxies` 解析节点 |
| `nativeNodeDelay` | `true` | `/proxies/{name}/delay` 测真实代理链路 |
| `nativeGroupDelay` | `false` | sing-box 的组延迟接口只健康检查 selector/urltest 当前成员，因此批量测速由引擎逐节点显式探测 |
| `proxyHttp` / `proxyHttps` | `true` | 支持经代理的 HTTP / HTTPS 探测 |
| `tcp` / `tls` / `dns` / `icmp` | `true` | 支持原生直连诊断（走 `/probe/direct`） |
| `batch` / `cancel` | `true` | 支持有界批量与取消 |

## 4. 直连测试语义

`net::direct` 的结果与代理延迟严格区分，UI 标注「不经过当前代理节点」。

| `mode` | 流程 | 说明 |
| --- | --- | --- |
| `tcp` | DNS → TCP connect | 只报告 TCP 连通性，不计为代理延迟 |
| `tls` | DNS → TCP → TLS 握手 + 证书验证 | 不关闭证书校验 |
| `http` / `https` | 完整 HTTP 事务（受 `downloadLimit` 限制读取体） | 默认最多跟随 `3` 次重定向（`followRedirects` 可调 `0–5`，`0` 表示不跟随）；次数写入 `nativeResult.redirects` |
| `dns` | UDP 查询，失败或截断自动回退 TCP | `qtype` 支持 `A`（默认）/ `AAAA` / `CNAME` / `MX` / `TXT` / `NS` / `SRV` / `PTR`（大小写不敏感），非法类型返回 `dns_error` |
| `icmp` | ICMPv4 / ICMPv6 echo | 统计 min / max / avg / jitter / 丢包；无权限时明确返回 `permission_denied` |

直连诊断遇到 `198.18.0.0/15` 网段地址时会改用 `flclash.probe.dns`（默认 `223.5.5.5:53`，也可由请求 `dnsServer` 指定）重新解析，避免把残留 TUN / 假 IP 路径当成公网直连结果；`SOCK_DGRAM` ping socket 被 `ping_group_range` 拒绝时回退 `SOCK_RAW`。

## 5. API

所有接口前缀均为 `/flclash/api`（鉴权方式与全局一致：`X-FlClash-Secret` 或 `Authorization: Bearer`；请求体 JSON 字段均为 camelCase）。

| 方法与路径 | 说明 |
| --- | --- |
| `GET /probe/capabilities` | 返回当前内核识别 `KernelInfo` 与能力矩阵 `KernelCapabilities` |
| `POST /probe/batch` | 启动批量测速（见下方参数说明） |
| `POST /probe/cancel` | 取消进行中的探测任务 |
| `POST /probe/direct` | 单次直连诊断，请求体为 `DirectRequest` |

### `POST /probe/batch`（`BatchRequest`）

| 字段 | 类型 | 默认 / 约束 | 说明 |
| --- | --- | --- | --- |
| `group` | string | `""` | 指定策略组名（与 `nodes` 配合筛选目标） |
| `nodes` | string[] | `[]` | 指定节点名列表；为空时按 `group` 或当前视图范围解析 |
| `mode` | string | `"native"` | 允许 `native` / `http` / `https`；传 `tcp` / `tls` / `dns` / `icmp` 会返回 `unsupported` 错误并提示改用 `/probe/direct`（批量测速只走代理链路） |
| `url` | string | UCI `probe.url` 或 `https://www.gstatic.com/generate_204` | 测速目标 URL |
| `timeoutMs` | number | UCI `probe.timeout_ms`（默认 `5000`），范围 `500–30000` | 单节点超时（毫秒） |
| `concurrency` | number | UCI `probe.concurrency` 或按内存推导，范围 `1–16` | 并发上限，不超过目标节点数 |
| `label` | string | `""` | 任务展示标签 |

### `POST /probe/direct`（`DirectRequest`）

| 字段 | 类型 | 默认 | 说明 |
| --- | --- | --- | --- |
| `target` | string | 必填语义 | 目标主机 / IP / URL / 域名 |
| `mode` | string | `http`（留空时默认 `http`） | `tcp` / `tls` / `http` / `https` / `dns` / `icmp`（不区分大小写） |
| `timeoutMs` | number | `5000`（范围 `500–30000`） | 超时毫秒数 |
| `dnsServer` | string | `flclash.probe.dns` | 覆盖直连 DNS 服务器 |
| `qtype` | string | `A` | DNS 记录类型 |
| `downloadLimit` | number | `256 KiB`（范围 `1 KiB–4 MiB`） | HTTP(S) 最大读取字节数 |
| `followRedirects` | number | `3`（上限 `5`） | 最大跟随重定向次数，`0` 表示不跟随 |

批量探测结果通过 `proxy.delay` 事件推送到 WebUI 代理页与 LuCI 状态视图；任务进度可通过 `GET /tasks` 与 `GET /tasks/{id}` 查询。

## 6. 已知限制

- ICMPv6 代码路径已实现，但尚未在真机网络独立验证；500 节点级压力测试尚未在真机执行。
- 批量测速只覆盖代理链路（`native` / `http` / `https`）；直连类协议测试需逐项调用 `/probe/direct`。
- HTTP 重定向默认最多跟随 3 次，上限 5 次。
- 节点域名由 sing-box 在拨号时按 TTL 重新解析，不改写为字面量 IP；机场轮换节点 IP 时依赖 DNS 引擎的故障转移与直连失效 IP 保护机制。
- 节点带 `mptcp: true` 时转换器会补 `tcp_multi_path: true`，若节点端要求完整多子流而单路径链路不支持，仍可能返回 502；这属于节点/链路能力限制，按实际错误展示，不做结果伪造。
