# Rust 原生异步探针引擎

> 对应代码：`flclash-api/src/probe/`。仅服务 `sing-box` 内核；节点延迟、直连诊断与批量测速共用同一套调度与错误模型。

---

## 1. 设计目标

早期 WebUI 测速由前端直接发起 `/proxies/{name}/delay` 或 group-delay，后端把请求透传给 sing-box 控制器。这带来几个问题：并发无上限、没有统一取消与任务上下文、控制器在 keep-alive 下返回 `Content-Length` 但不关闭连接时 `read_to_end` 会误判超时、失败原因被压成单一 `timeout`，且无法把代理链路与直连网络故障区分开。

原生探针引擎把测速收敛为后端统一调度：有界并发、可取消、按内核代际隔离结果，并保留分阶段的结构化错误。

## 2. 架构

```text
POST /flclash/api/probe/batch  ·  /probe/cancel  ·  /probe/direct
        │
        ▼
ProbeEngine（Arc<AppState>.probe，单实例）
  ├── epoch（内核代际栅栏）+ CancellationToken（整批/单任务取消）
  ├── Semaphore（并发上限）+ JoinSet（有界批量调度，边完成边回收）
  ├── TaskManager / EventBus（任务进度与 proxy.delay 事件）
  ├── Adapter → sing-box Clash API（127.0.0.1:9097）
  │     ├── GET /version                 → 内核识别与可用性
  │     ├── GET /proxies                 → UnifiedNode 列表
  │     └── GET /proxies/{name}/delay    → 真实代理链路延迟
  └── net::direct（直连 TCP / TLS / HTTP / HTTPS / DNS / ICMP）
        │
        ▼
ProbeResult → 统计 → 事件 `proxy.delay` → WebUI 节点卡片 / LuCI 状态页
```

核心文件：

| 文件 | 职责 |
| --- | --- |
| `engine.rs` | `ProbeEngine`、`BatchRequest`、批量调度、epoch 与取消 |
| `kernel.rs` | `detect` / `capabilities` / `Adapter`，与 sing-box 控制器交互 |
| `node.rs` | 节点身份指纹与回退 ID |
| `net.rs` | 直连诊断传输层（TCP / TLS / HTTP / DNS / ICMP） |
| `types.rs` | `UnifiedNode`、`ProbeOptions`、`ProbeResult`、`ProbeError` 等统一模型 |

### 2.1 调度与生命周期

- **单批互斥**：同一时刻只允许一个批量任务在跑；重复点击复用正在进行的 `taskId`，不叠加控制器负载。
- **有界并发**：并发数由 `probe.concurrency`（默认 8，最大 16）或按 `/proc/meminfo` 自动推导（<128 MB → 4，<512 MB → 6，其余 → 8）；`Semaphore` 限制并发，`JoinSet` 边完成边回收结果，不会创建无界 future。
- **代际隔离**：`begin_kernel_switch()` 递增 `epoch` 并取消所有 token；晚到的旧任务结果因 epoch 不匹配被丢弃，不会写入新内核的节点视图。
- **取消**：`POST /probe/cancel` 按任务 ID 取消，返回被取消的批次数；已完成的结果保留，整批取消不丢已测出的数据。

### 2.2 节点身份

sing-box 的 Clash API 可能不返回稳定的 `id`，因此节点身份按以下顺序确定：

1. 控制器返回的稳定 ID（若存在）。
2. `config.yaml.singbox.json` 中 `outbounds` 的配置指纹（FNV-1a 64，凭据参与哈希但不输出）。
3. 回退到 `name + type` 的派生 ID。

所有结果都带 `kernel` 字段，不与其它来源的结果混用。

### 2.3 错误模型

`ProbeError` 保留 `code`、`stage`、`message`、`native` 四层信息：控制器错误在脱敏后原样保留，不把 DNS / TCP / TLS / HTTP / 代理失败统一改写成 `timeout`。这样前端能区分「节点不存在」「代理握手失败」「上游不可用」与「网络超时」。

## 3. 能力矩阵

`GET /probe/capabilities` 返回的当前能力：

| 能力 | 支持 | 说明 |
| --- | --- | --- |
| `nodeList` | ✅ | 从 `/proxies` 解析节点 |
| `nativeNodeDelay` | ✅ | `/proxies/{name}/delay` 测真实代理链路 |
| `nativeGroupDelay` | ❌ | sing-box 的 `/group/{name}/delay` 只健康检查 selector/urltest 的**当前选中成员**，因此引擎逐节点显式探测 |
| `proxyHttp` / `proxyHttps` | ✅ | 经代理的 HTTP / HTTPS 探测 |
| `tcp` / `tls` / `dns` / `icmp` | ✅ | 原生直连诊断 |
| `batch` / `cancel` | ✅ | 有界批量与取消 |

## 4. 直连测试语义

`net::direct` 的结果与代理延迟严格区分，UI 明确标注「不经过当前代理节点」。

| `mode` | 流程 | 说明 |
| --- | --- | --- |
| `tcp` | DNS → TCP connect | 只报告 TCP 连通性，不标记为代理延迟 |
| `tls` | DNS → TCP → TLS 握手 + 证书验证 | 不关闭证书校验 |
| `http` / `https` | 完整 HTTP 事务 | 协议前缀严格匹配；默认最多跟随 3 次重定向（可调，最大 5），次数在 `nativeResult.redirects` 返回 |
| `dns` | UDP/TCP 查询 | 支持 A / AAAA / CNAME / MX / TXT / NS / SRV / PTR，UDP 失败或截断时回退 TCP |
| `icmp` | ICMPv4 / ICMPv6 echo | 统计 min / max / avg / jitter / 丢包；无权限时明确返回 `permission_denied`，不伪装成功 |

直连诊断遇到 `198.18.0.0/15`（内核 fake-ip 段）时会改用 `flclash.probe.dns`（默认 `223.5.5.5:53`）重新解析，避免把 TUN/fake-ip 路径当成公网直连结果；`SOCK_DGRAM` ping socket 被 `ping_group_range` 拒绝时回退 `SOCK_RAW`。

## 5. API

| 方法与路径 | 说明 |
| --- | --- |
| `GET /probe/capabilities` | 内核识别与能力矩阵（`KernelInfo` / `KernelCapabilities`） |
| `POST /probe/batch` | 启动批量探测；支持 `group`、`nodes`、`mode`、`url`、`timeoutMs`、`concurrency`、`label` |
| `POST /probe/cancel` | 取消进行中的探测任务 |
| `POST /probe/direct` | 单次直连诊断（`DirectRequest`：`target`、`mode`、`timeoutMs`、`dnsServer`、`qtype`、`downloadLimit`、`followRedirects`） |

批量探测结果通过 `proxy.delay` 事件推送到 WebUI 节点卡片与 LuCI 状态视图；任务进度可通过 `/tasks` 与 `/tasks/{id}` 查询。

## 6. 已知限制

- ICMPv6 代码路径已实现，但尚未在真机网络独立验证。
- HTTP 重定向默认最多跟随 3 次，上限 5 次。
- 500 节点压力测试尚未在真机执行（需要构造大配置或 mock 控制器）。
- 节点域名由 sing-box 在拨号时按 TTL 重新解析，不再把节点 `server` 改写为字面量 IP；机场轮换节点 IP 或地址族变化时，依赖订阅侧解析结果与 DNS 引擎的故障转移。
- 节点带 `mptcp: true` 时转换器会补 `tcp_multi_path: true`，但节点端若只接受完整 MPTCP 多子流，单路径 sing-box 仍可能返回 502；这是节点能力限制，按实际错误展示。
- 节点上游整体异常时，代理链路探测与直连探测会如实反映失败，不做结果伪造。
