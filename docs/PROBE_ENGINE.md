# Rust Native Async Probe Engine — 源码审计与实现说明

版本：`1.7.0`  
审计时间：2026-12-02  
项目：`luci-app-flclash`

## 1. 现有架构（基于仓库与设备源码）

```text
LuCI 视图 (status.js / proxies.js / tools.js)
        │
        ▼
/www/flclash/js/api.js  →  /flclash/api/*（前端静态 API 客户端）
        │
        ▼
flclash-api（Tokio + axum，127.0.0.1:9099 或 unix socket）
        │
        ├── profiles.rs / coremgmt.rs  →  /etc/init.d/flclash → 内核进程
        ├── ctrl.rs                  →  控制器 HTTP（现支持 Content-Length/chunked/EOF）
        ├── api.rs                   →  auth + 原有 API
        └── probe/                   →  新增统一探测引擎
```

两套内核都不是“另一个代理二进制”的简单别名：它们各自有独立的配置格式、启动参数、控制器行为与节点表示。

| 项目 | mihomo | sing-box |
|---|---|---|
| 设备版本 | `v1.19.34` | `1.15.0-alpha.13` |
| 配置 | `/etc/flclash/config.yaml` | `/etc/flclash/config.yaml.singbox.json` |
| 控制器 | Clash controller `/version`、`/proxies`、`/proxies/{name}/delay` | 同路径的 Clash API 兼容层 |
| 节点稳定 ID | `/proxies` 返回 `id`（UUID） | 部分版本不返回 `id`，使用配置指纹回退 |
| 组延迟 | `/group/{name}/delay` 可用 | selector/urltest 组只健康检查当前成员；统一引擎逐节点测试 |
| 节点名称 | 来自配置 `proxies[].name` | 来自 `outbounds[].tag` |
| 切换 | `coremgmt::switch` 生成 config.yaml | 转换为 `config.yaml.singbox.json` 后启动 |

## 2. 原测速调用链与瓶颈

原 WebUI 的测速是前端发起多次 `/proxies/{name}/delay` 或 group-delay，后端 `ctrl_req` 直接转发控制器。问题：

1. 前端并发无统一上限，节点多时同时打控制器。
2. 没有队列超时、没有统一取消、没有任务上下文；切换内核时旧请求仍可能回来。
3. `ctrl_req` 使用 `read_to_end`，在 SSH 隧道/keep-alive 下控制器返回 `Content-Length` 但不关闭连接，健康检查误判超时。
4. 失败原因被压缩成单一超时，无法区分代理握手、节点不存在、API 不可用。
5. 没有统一的直连 DNS/TCP/TLS/HTTP/ICMP 诊断，无法与代理延迟区分。

## 3. 新引擎架构

```text
POST /flclash/api/probe/batch
        │
        ▼
ProbeEngine（单实例，Arc<AppState>.probe）
  ├── TaskManager / EventBus（复用原有任务与事件）
  ├── epoch（内核切换代际）
  ├── Semaphore（并发上限，默认 8，最大 16）
  ├── JoinSet（有界批量调度，边完成边回收）
  ├── CancellationToken（整批取消）
        │
        ▼
KernelAdapter（按 coremgmt 实际内核选择）
  ├── /version 与控制器可用性
  ├── /proxies 解析 → UnifiedNode
  ├── /proxies/{name}/delay?timeout&url（真实代理链路）
  └── 原生错误 + 统一错误
        │
        ▼
ProbeResult → stats → event `proxy.delay` → WebUI 节点卡片
```

### 3.1 节点身份

- mihomo：优先 `kind:id`（控制器 UUID），稳定且不受重命名影响。
- sing-box：控制器无 `id` 时，使用 `config.yaml.singbox.json` 的 `outbounds` 配置指纹（FNV-1a 64，凭据参与哈希但不输出）；最后才退回 `name+type`。
- 所有节点结果都带 `kernel`，不会与另一内核结果混用。

### 3.2 错误模型

`ProbeError` 保留 `code`、`stage`、`message`、`native`。控制器错误原样保留（脱敏后），不会把 DNS/TCP/TLS/HTTP/代理失败统一改写成 timeout。

### 3.3 生命周期

`profiles::service()` 的 stop/restart 与 `coremgmt::switch()` 在切换前调用 `ProbeEngine::begin_kernel_switch()`：递增 epoch 并取消所有 token。晚到的旧任务结果因 epoch 不匹配被丢弃，不会写入新内核节点视图。

## 4. 能力矩阵

| 功能 | mihomo | sing-box | 统一适配层 |
|---|---|---|---|
| 内核识别 | `coremgmt::active` + `/version` | 同左；API banner 兜底 | `KernelInfo` |
| 版本 | `/version` | `/version` | 统一字段 |
| 节点列表 | `/proxies` | `/proxies` | `UnifiedNode` |
| 节点唯一标识 | 控制器 `id` | 配置指纹回退 | `nodeId` |
| 节点延迟 | `/proxies/{name}/delay` | 同路径 | `probe_node` |
| 组延迟 | 原生 `/group/{name}/delay` | 不信任整组，逐节点 | 统一逐节点 |
| TCP 直连 | 引擎 socket2/Tokio | 同左 | `probe_direct(tcp)` |
| TLS 直连 | 引擎 rustls | 同左 | `probe_direct(tls)` |
| HTTP/HTTPS 直连 | 引擎手写 HTTP/1.1 | 同左 | `probe_direct(http/https)` |
| DNS 直连 | 引擎 UDP/TCP | 同左 | `probe_direct(dns)` |
| ICMP | ping socket（需权限） | 同左 | `probe_direct(icmp)` |
| 批量 | 统一 JoinSet/Semaphore | 同左 | `probe_batch` |
| 取消 | CancellationToken | 同左 | `probe_cancel` |
| 超时 | 控制器 timeout + 引擎阶段超时 | 同左 | 分阶段错误 |

## 5. 直连测试语义

- `tcp`：DNS → TCP connect，只报告 TCP，不标记为代理延迟。
- `tls`：DNS → TCP → TLS 握手 + 证书验证，不关闭证书校验。
- `http`：仅接受 `http://`；`https`：仅接受 `https://`。
- `dns`：支持 A/AAAA/CNAME/MX/TXT/NS/SRV/PTR，UDP 失败/截断时 TCP 回退。
- `icmp`：ICMPv4/ICMPv6 echo，统计 min/max/avg/jitter/丢包；无权限时明确返回错误，不伪装成功。
- 直连结果 UI 明确标注“不经过当前代理节点”。

## 6. 真实测试记录

- `cargo test`：126 项通过（含 10 项 probe 单测）。
- 本地 mihomo（设备隧道）：4 节点批量成功，`SGP 71ms / HKG 105ms / TWN 145ms / USA 219ms`，总任务约 1.4s，P50 125ms、P90 196.8ms、P95 207.9ms。
- 取消：并发 1、超时 5000，启动后立即取消，任务 `done`、`cancelled:true`，保留已完成结果。
- 设备切换 sing-box 后 `capabilities` 正确识别 `kind=sing-box`、`apiVersion=sing-box 1.15.0-alpha.13`，epoch 自增；但该设备上 sing-box outbound 连接节点服务器失败（日志 `dial tcp 155.103.116.238:32001: connect: no route to host`，`curl -x 7892` 被 reset），逐节点 `/delay` 返回 HTTP 503。引擎将 503 归一化为 `proxy_handshake_error`，未返回伪造延迟；切回 mihomo 后同一批量任务正常。该问题属于设备上的 sing-box outbound/路由环境，不是 Adapter 把不支持伪装成成功。
- 直连本地 VM：`https://example.com/` 200（DNS 3ms/TCP 144ms/TLS 147ms/TTFB 333ms/总 629ms）；`https://www.baidu.com/` 200；`http://example.com/` 200；ICMP `1.1.1.1` 平均 92ms；`https://httpbingo.org/redirect/2` 200，`redirects=2`。

## 6.1 设备实测补充（1.7.0 首包）

- 设备 `1.7.0` 安装后，`/flclash/api/probe/capabilities` 返回 `running:true`、`apiVersion:v1.19.34`。
- 设备直连 `https://example.com/` 当时返回 `198.18.0.4`（内核 fake-ip）和 1ms TCP；这是 TUN/fake-ip 路径，不能当作公网直连结果。随后加入 fake-ip 检测：`198.18.0.0/15` 会改用 `flclash.probe.dns`（默认 `223.5.5.5:53`）重新解析，避免把 TUN 路径当成直连。
- 设备 ICMP 首包返回 `permission_denied`（`SOCK_DGRAM` ping socket 被 `ping_group_range` 拒绝）；已加入 `SOCK_RAW` 回退，RAW IPv4 接收会跳过 IP 头。需要新包复测。

## 7. 已知限制

- ICMPv6 代码路径已实现，但当前设备/网络未做独立实机验证。
- HTTP 重定向默认最多跟随 3 次（请求可用 `followRedirects` 调整，最大 5），次数在 `nativeResult.redirects` 返回。
- 500 节点压力测试需要构造配置或 mock 控制器，尚未在真机执行。
- sing-box 的稳定 ID 依赖 `config.yaml.singbox.json` 指纹；设备切换后 Adapter 能完成识别、节点读取和错误归一化，但该设备 sing-box outbound 到节点服务器不可用，因此未取得真实 sing-box 延迟；长期订阅更新后的 ID 变化仍需观察。
- 直连 DNS 在本地 VM 的 `127.0.0.1:1053` 不是设备 DNS；设备上 `127.0.0.1:1053` 是内核 fake-ip DNS，返回 `198.18.x.x`，DNS 诊断模式会如实显示该结果。
