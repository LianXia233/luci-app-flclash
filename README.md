<div align="center">

# FlClash for OpenWrt

**单包交付 · 纯 sing-box · Rust/Tokio 后端与原生 DNS 引擎 · 双 Web 界面**

<a href="https://github.com/LianXia233/luci-app-flclash/releases"><img alt="version" src="https://img.shields.io/badge/version-2.2.24-0f766e?style=flat-square"></a>
<a href="https://github.com/LianXia233/luci-app-flclash/actions/workflows/build-apk.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/LianXia233/luci-app-flclash/build-apk.yml?style=flat-square&label=CI"></a>
<a href="https://github.com/SagerNet/sing-box"><img alt="sing-box" src="https://img.shields.io/badge/sing--box-%E2%89%A5%201.15.0--alpha13-0891b2?style=flat-square"></a>
<a href="#安装与支持矩阵"><img alt="arch" src="https://img.shields.io/badge/arch-aarch64%20%7C%20x86__64-0891b2?style=flat-square"></a>
<a href="LICENSE"><img alt="license" src="https://img.shields.io/badge/license-GPL--3.0--only-0f766e?style=flat-square"></a>

[功能亮点](#功能亮点) · [快速开始](#快速开始) · [DNS 与接管](#dns-与透明接管) · [架构与端口](#架构与端口) · [常用配置](#常用-uci-配置) · [API 与排障](#api-与故障排查)

</div>

---

## 概览

把 **sing-box 数据面**、**Rust/Tokio 后端（REST/WS + 规则引擎 + DNS 引擎）**、**原生 LuCI 四视图**和 **13 页 HTML5 WebUI** 打包进**一个 `.apk` / `.ipk`**。

- **内核跟随系统 feed**：只支持 `sing-box`（`>= 1.15.0-alpha13`），不随包捆绑内核；升级内核由固件包管理器负责。
- **订阅即导入**：Clash YAML / 分享链接统一转换为 sing-box 原生 JSON，启动前经 `sing-box check` 预检，不合格配置不覆盖线上配置。
- **界面全端自适应**：PC、平板、手机三端排版；WebUI 支持浅色 / 深色 / 跟随系统主题，内层表格不截留页面滚动。

## 功能亮点

| 模块 | 能力 |
| --- | --- |
| **原生 LuCI 四视图** | 服务 → FlClash：**客户端设置**（运行概览、接管模式、IPv6/QUIC、LAN ACL、WebUI 密钥）· **订阅与配置**（多订阅管理、流量进度、单链接导入、跨订阅选节点、YAML 编辑）· **高级设置**（运行时、DNS 引擎、混入、规则与 Geo、快照备份五个页签）· **服务状态**（连通性与出口 IP、环境体检、内核端口预检、分类日志） |
| **HTML5 WebUI（13 页）** | 独立入口 `:9098/flclash/`：**5 个主页面**（仪表盘、代理、配置、连接、工具）+ **8 个工具子页**（DNS 查询、DNS 引擎、日志、规则、设置、备份与恢复、配置混入、访问控制）；手机端底部 5 键导航与自适应滑块 |
| **透明代理与 ACL** | TPROXY（默认）/ REDIRECT / TUN / 关闭四种模式；端口范围（全部 / 常用 / 自定义）、IP·CIDR·MAC 访问控制、绕过网段端口、路由器本机 TCP 接管、QUIC 与 IPv6 策略 |
| **稳定收敛与自愈** | `nft -c` 预检通过后才替换规则表；失败自动回退；硬件卸载按快照关闭与还原；其他内核规则共存不误删；WAN 侧默认拒绝访问内部端口；`sysupgrade` 保留订阅、密钥、mixin 与 Geo 规则 |

## 界面预览

<details>
<summary>展开查看界面截图（早期版本截图，最新排版以实机为准）</summary>

| HTML5 WebUI · 仪表盘 | LuCI · 客户端设置 |
| --- | --- |
| <img src="docs/screenshots/webui-dashboard.png" alt="WebUI 仪表盘" width="600"> | <img src="docs/screenshots/luci-client.png" alt="LuCI 客户端设置" width="600"> |

| LuCI · 订阅与配置 | LuCI · 服务状态 |
| --- | --- |
| <img src="docs/screenshots/luci-profiles.png" alt="LuCI 订阅与配置" width="600"> | <img src="docs/screenshots/luci-status.png" alt="LuCI 服务状态" width="600"> |

| LuCI · 高级设置 | LuCI · 节点选择 |
| --- | --- |
| <img src="docs/screenshots/luci-advanced.png" alt="LuCI 高级设置" width="600"> | <img src="docs/screenshots/luci-node.png" alt="LuCI 节点选择" width="600"> |

</details>

## 快速开始

### 安装与支持矩阵

内核包名依赖为 `sing-box (>=1.15.0_alpha13)`，安装时会由包管理器一并安装或校验。所有 Release 包同时覆盖 `aarch64_cortex-a53`（如 `mediatek/filogic`）与 `x86_64` 两种架构：

| 固件版本 | 包格式 | 文件名后缀 |
| --- | --- | --- |
| ImmortalWrt `25.12.2` / `SNAPSHOT` | `.apk` | `..._immortalwrt-25.12.2.apk` / `..._immortalwrt-snapshot.apk` |
| OpenWrt `25.12` | `.apk` | `..._openwrt-25.12.apk` |
| OpenWrt `24.10` / `23.05` | `.ipk` | `..._openwrt-24.10.ipk` / `..._openwrt-23.05.ipk` |

从 [Releases](https://github.com/LianXia233/luci-app-flclash/releases) 下载对应设备架构与固件版本的包后上传至路由器执行：

```sh
# OpenWrt / ImmortalWrt 25.x（APK；SDK 签名不在默认信任库，首次安装加 --allow-untrusted）
apk add --allow-untrusted ./luci-app-flclash_*.apk

# OpenWrt 23.05 / 24.10（IPK）
opkg install ./luci-app-flclash_*.ipk
```

> 从 1.x 升级可直接覆盖安装：`uci-defaults` 会自动清理 `core_type` 等废弃字段，保留订阅、mixin 与 `api.secret`。旧版若残留 `mihomo` 二进制由包管理器清理。

### 服务实例与首次使用

`/etc/init.d/flclash` 管理三个 procd 实例：

| 实例 | 开机自启 | 作用 |
| --- | --- | --- |
| `api` | 开启 | WebUI 与 Rust 后端（默认 `:9098`） |
| `core` | 跟随 `main.enabled`（默认关） | sing-box 内核 |
| `converge` | 开启 | 60 秒周期收敛 nft / 策略路由 / DNS 接管状态 |

1. 打开 **LuCI → 服务 → FlClash**，在「订阅与配置」导入订阅 URL、分享链接（`ss` / `ssr` / `vmess` / `vless` / `trojan` / `hysteria(2)` / `tuic` / `anytls`）或本地 YAML。
2. 在「客户端设置」确认透明代理模式（启用代理时默认 TPROXY）、IPv6 策略与局域网 ACL，生成 WebUI 登录密钥并保存应用。
3. 需要独立面板时访问 `http://<路由器LAN地址>:9098/flclash/`，或从 LuCI 免密跳转进入。

## DNS 与透明接管

### 原生 DNS 引擎（内置 `dnsengine`，监听 `:1055`）

dnsmasq 上游指向本引擎（`:1055`），负责分流、缓存、规则预设、广告/AAAA 过滤、审计与故障转移。代理域名在 `foreign_via=core`（默认）下交给 sing-box `:1053` 解析，保留内核分流规则；`fake-ip` 固定关闭，统一 `redir-host`。

| 机制 | 当前实现（2.2.24） |
| --- | --- |
| **分流模式** | `compat`（默认）：未命中规则先查国内，A/AAAA 无地址或全部非 CN IP 时改查国外并写入内存学习表；`safe`：未命中规则直接走国外 |
| **学习自愈** | 学习记录 `learn_ttl` 默认 **3600 秒**（上限 86400 秒），单次非 CN CDN 解析结果不会长期钉死域名走向 |
| **国内上游与竞速** | 默认 `dot.pub` DoT（池化复用，每 key 最多 4 条连接、空闲 25s 回收）+ 阿里/腾讯 DoH；`200ms` 优先首发窗口 + **连续补位滑窗**：任一上游失败/超时立即补发后续候选，不等整批结束 |
| **健康熔断** | 连接错误与 DNS `SERVFAIL` / `REFUSED` / `FORMERR` 均计入上游失败，连续 5 次失败进入 60 秒冷却 |
| **缓存策略** | 默认容量 `20000`；新鲜 TTL 封顶 **120s**，过期后的防陈旧窗口独立封顶 **120s**（单条总寿命 ≤240s），到期前后台异步刷新；`POST /dns/engine/flush` 可手动清空 |
| **高效缓存与并发** | 多分组候选键查询只计一次命中/未命中；同一域名的并发冷请求合并为一次上游解析（singleflight），再各自按请求 ID 应答 |
| **上游隔离** | 国内组包含引导/兜底 DNS；国外组由内核 DNS、`proxy_dns` 与 `foreign_dns` 组成，**不混入国内明文 UDP 兜底**，避免污染结果误挂「代理」标签；sing-box 内部国外 evaluate 超时 `1500ms`（低于外层 `1800ms` 预算） |
| **防泄漏与友好拦截** | 广告、AAAA、`block_qtypes` 屏蔽统一返回带 SOA 的 `NOERROR`（NODATA），减少客户端重查与 HTTPDNS 回退；IPv6 关闭时 AAAA 直接本地 NODATA |
| **节点与直连保护** | 节点域名仅用当前订阅 `proxy-server-nameserver` 直连解析（缺失则用国内引导，不跨订阅借用）；`direct` 拨号超时的 IP 按 `failed_ip_ttl`（默认 300s）在应答中剔除并加入 nft 代理逃生集合，30s 内 12 个不同目标超时触发整体断网熔断保护 |

### 透明接管与安全收口

- **nft 归属**：仅管理 `table inet flclash`；TUN 模式复用 sing-box `auto_redirect`（`table inet sing-box`），不重复写劫持链。本机 UDP 不做 OUTPUT 劫持，下挂设备 UDP 由 `prerouting_udp` 接管。
- **硬件卸载与 DHCP 守护**：接管期间自动关闭 flow offloading 并按快照恢复；dnsmasq 重启带文件锁与 10s 冷却，自动守护 UDP 67 与 `dhcp-range`（可用 `proxy.dhcp_guard=0` 关闭）。
- **WAN 收口**：fw4 include 默认拒绝非 LAN 访问 `7892–7895 / 1053 / 1055 / 9098`；`webui.wan_access=0` 时 `flclash-api` 只绑定 LAN 地址（写入 `/var/run/flclash/api.listen`），开启 WAN 访问后才监听通配地址。
- **日志与隐私**：核心日志经控制器流按 15s 窗口折叠脱敏后写入进程内 256 KiB 日志环，默认不直写系统 syslog；诊断包自动脱敏节点地址、订阅凭据与机场私有 DoH。

## 架构与端口

```text
浏览器 ─► LuCI 四视图 ─► rpcd (ubus: luci.flclash，ACL 校验)
                              │  读取 /var/run/flclash/api.listen 寻址
                              ▼
       :9098/flclash/ ──► flclash-api (Rust/Tokio)
       (HTML5 WebUI)          ├─► 127.0.0.1:9097  sing-box clash_api
                              ├─► nft / 策略路由 / fw4 / procd（规则收敛与自愈）
                              └─► DNS 引擎 :1055 ◄─ dnsmasq :53
                                      ├─ 国内 DoT/DoH（直连）
                                      └─ 国外组 → 127.0.0.1:1053（sing-box DNS）/ 直连境外 DoH
```

| 端口 | 用途 | 说明 |
| --- | --- | --- |
| `9098` | WebUI + REST/WS API | 默认绑定 LAN 地址（`webui.wan_access=1` 时监听全部接口） |
| `9097` | sing-box `clash_api` | 仅 `127.0.0.1` |
| `1055` | 原生 DNS 引擎 | UDP/TCP，dnsmasq 上游（WAN 侧已收口） |
| `1053` | sing-box 内核 DNS | 代理域名解析上游 |
| `7892` | mixed HTTP/SOCKS | 局域网代理入口 |
| `7893` / `7894` | REDIRECT / TPROXY | 透明代理监听端口 |
| `7895` | 直连失败 IP 逃生入口 | 仅接收插件 nft 规则重定向的异常目标流量 |

## 常用 UCI 配置

配置文件 `/etc/config/flclash`，主要 section 为 `main` / `probe` / `proxy` / `dns` / `api` / `webui` / `update`。

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `main.enabled` | `0` | 是否开机自启 sing-box 内核 |
| `main.mode` | `rule` | `rule` / `global` / `direct`（写入 sing-box 配置时烘焙，改动后需重新应用配置） |
| `main.mixed_port` | `7892` | 混合代理端口 |
| `proxy.mode` | `off` | `off` / `tproxy` / `redirect` / `tun`（在 LuCI/WebUI 开启代理时默认使用 `tproxy`） |
| `proxy.acl_mode` | `all` | `all` / `allow` / `block`，配合 `proxy.acl_ip` / `acl_mac` 列表 |
| `proxy.ipv6` / `proxy.quic` | `proxy` | `ipv6`: `proxy` / `off` / `direct`；`quic`: `proxy` / `reject` / `bypass` |
| `dns.engine_mode` | `compat` | `compat` / `safe` |
| `dns.foreign_via` | `core` | `core`（经 sing-box 代理解析）/ `direct`（直连 `foreign_dns`） |
| `dns.rule_preset` | `loyalsoldier` | `none` / `loyalsoldier` / `full` / `plus`（`block` 类预设仅在 `dns.block_ads=1` 时加载） |
| `dns.cache_size` / `cache_lazy_ttl` | `20000` / `120` | 缓存条数 / 防陈旧窗口秒数（新鲜 TTL 与防陈旧窗口各自 ≤120s） |
| `dns.learn_ttl` | `3600` | `compat` 模式国外学习结果保留秒数（上限 86400，0 关闭） |
| `dns.timeout_ms` / `concurrent` | `1800` / `2` | 单上游超时（ms）/ 竞速并发窗口宽度 |
| `dns.failed_ip_ttl` | `300` | 直连超时 IP 剔除与逃生时长（秒，0 关闭） |
| `webui.wan_access` | `0` | 是否允许 WAN 侧访问 WebUI/API |

> 探针默认参数位于 `[probe]`（并发 `8`、超时 `5000ms`）；`api.secret` 保存在 `/etc/flclash/api.secret`（权限 `0600`），不写进 UCI。完整字段以 `/etc/config/flclash` 注释为准。

## API 与故障排查

后端在 `:9098` 暴露 `/flclash/api/*`（支持请求头 `X-FlClash-Secret` 或 `Authorization: Bearer`；`/version` 公开）。主要接口分组：

- **状态与配置**：`GET /status` · `GET/PATCH /config` · `POST /config/validate` · `POST /service/{action}` · `GET /ws`（WebSocket）
- **订阅与节点**：`GET /profiles` · `POST /profiles/import` · `POST /profiles/{id}/apply` · `GET /proxies` · `POST /proxies/select` · `POST /proxies/delay` · `POST /probe/batch`
- **连接、规则与日志**：`GET /connections` · `DELETE /connections/{id}` · `GET /rules` · `GET /logs` · `GET /logs/raw`
- **DNS 与引擎**：`GET /dns/resolve` · `POST /dns/flush` · `GET /dns/engine` · `GET /dns/engine/queries` · `POST /dns/engine/flush` · `POST /dns/engine/reload` · `POST /dns/engine/rules/update`
- **备份与维护**：`GET/POST /backup` · `POST /backup/restore` · `GET/POST /system/geo` · 快照与订阅备份文件保存在 `/etc/flclash/`

常用排障命令（在路由器上执行）：

```sh
# 1. 服务、进程与 nft 状态
/etc/init.d/flclash status
pidof flclash-api sing-box dnsmasq
nft list table inet flclash

# 2. 查看引擎 DNS 状态与手动清缓存（自动读取实际监听地址）
API="http://$(cat /var/run/flclash/api.listen)/flclash/api"
SEC="$(cat /etc/flclash/api.secret)"
curl -s -H "X-FlClash-Secret: $SEC" "$API/dns/engine"
curl -s -X POST -H "X-FlClash-Secret: $SEC" "$API/dns/engine/flush"
logread | grep -E 'flclash|sing-box|dnsmasq' | tail -n 80
```

| 症状 | 优先检查 |
| --- | --- |
| **核心启动失败** | LuCI「服务状态」的环境体检与端口占用预检；执行 `flclash-api --rules preflight` 检查 TUN / kmod / CA / 时钟；确认 `sing-box version` ≥ `1.15.0-alpha13` |
| **国内网站解析异常** | 在 WebUI「工具 → DNS 引擎」查看运行错误与最近查询的上游分组；确认 dnsmasq 运行正常且指向 `:1055`（重载 dnsmasq 建议 `killall -HUP dnsmasq`） |
| **QQ / 图片加载慢或直连超时** | 检查 `dns.failed_ip_ttl` 是否非 0、`failed_direct_v4` 逃生集合是否生效；必要时在 DNS 引擎页手动清空缓存 |
| **规则源更新失败** | 下载会先直连、再经本地 `mixed_port`（默认 `7892`）代理最多重试 3 次；检查代理是否已连通与路由器时钟是否准确 |

## 构建与开发

CI（`.github/workflows/build-apk.yml`）在推送到 `main` 时自动构建并发布 `v${PKG_VERSION}` Release：

- **质量门槛**：`rust-tests` 作业在宿主机运行 `cargo test --locked`，并用真实 sing-box 二进制执行 `sing-box check` 与 `.srs` 编译校验；仓库另有 `gitleaks.yml` 扫描凭据。
- **交叉编译**：官方 Rust 工具链静态编译 `aarch64-unknown-linux-musl` 与 `x86_64-unknown-linux-musl`。
- **SDK 打包**：覆盖 10 个固件/架构组合（ImmortalWrt `25.12.2` / `SNAPSHOT`、OpenWrt `25.12` / `24.10` / `23.05` × `aarch64_cortex-a53` / `x86_64`）；CI 只打包 Geo `.srs` 规则数据，不打内核与 Clash `.dat`。
- **Actions 版本**：统一使用 Node 24 原生版本（`checkout@v7`、`upload-artifact@v7`、`download-artifact@v8`）。

本地提交前自检（Linux 环境）：

```sh
# Rust 单元测试（含 DNS 引擎与配置转换测试）
cargo test --locked --manifest-path flclash-api/Cargo.toml

# 前端脚本语法检查
for f in luci-app-flclash/htdocs/luci-static/resources/view/flclash/*.js \
         luci-app-flclash/root/www/flclash/js/*.js \
         luci-app-flclash/root/www/flclash/js/views/*.js; do
  node --check "$f"
done
sh -n luci-app-flclash/root/etc/init.d/flclash
sh -n luci-app-flclash/root/etc/uci-defaults/luci-flclash
```

### 已知限制

- 内核固定 `redir-host`，不支持 Fake-IP；sing-box 1.15+ 内置单一 TUN 协议栈，不提供 `stack` 选择。
- `runtimeMode` 不能经 clash_api 热切换，`global` / `direct` 改动需重新应用配置；不提供插件内在线更新内核功能（请用 `apk` / `opkg` 升级 feed 包）。

### 相关文档

- [AGENT.md](AGENT.md) — 协作者与 AI 代理手册：架构红线、版本同步、缓存戳与真机验证规范
- [docs/PROBE_ENGINE.md](docs/PROBE_ENGINE.md) — Rust 原生异步探针引擎说明
- [LICENSE](LICENSE) — GPL-3.0-only
