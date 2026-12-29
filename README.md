<div align="center">

# FlClash for OpenWrt / ImmortalWrt

**单包 APK/IPK · 仅 sing-box（跟随 feed 版本） · Rust 原生规则/DNS 引擎 · 原生 LuCI 多视图 + HTML5 WebUI**

<a href="https://github.com/LianXia233/luci-app-flclash/releases"><img alt="version" height="20" src="https://img.shields.io/badge/version-2.2.23-0f766e?style=flat-square"></a>
<a href="LICENSE"><img alt="license" height="20" src="https://img.shields.io/badge/license-GPL--3.0--only-0f766e?style=flat-square"></a>
<a href="#兼容性与限制"><img alt="arch" height="20" src="https://img.shields.io/badge/arch-aarch64__cortex--a53%20%7C%20x86__64-0891b2?style=flat-square"></a>
<a href="https://github.com/SagerNet/sing-box"><img alt="sing-box" height="20" src="https://img.shields.io/badge/core-sing--box%20%3E%3D%201.15.0--alpha13-0891b2?style=flat-square"></a>
<a href="https://github.com/LianXia233/luci-app-flclash/actions/workflows/build-apk.yml"><img alt="CI" height="20" src="https://img.shields.io/github/actions/workflow/status/LianXia233/luci-app-flclash/build-apk.yml?style=flat-square&label=CI"></a>

[概览](#概览) · [功能亮点](#功能亮点) · [界面预览](#界面预览) · [快速开始](#快速开始) · [架构](#架构) · [防火墙规则](#防火墙规则) · [配置项](#配置项) · [API 总览](#api-总览) · [构建与验证](#构建与验证) · [故障排查](#故障排查) · [兼容性与限制](#兼容性与限制) · [更多文档](#更多文档)

</div>

---

## 概览

FlClash 的 OpenWrt 移植：把 **[SagerNet/sing-box](https://github.com/SagerNet/sing-box) 内核**、**Rust/Tokio API 与原生规则/DNS 引擎**、**原生 LuCI 多视图**与 **HTML5 WebUI** 装进**一个包**。OpenWrt 25.x / ImmortalWrt 为 `.apk`，23.05 / 24.10 为 `.ipk`。

只支持 `sing-box`，且内核不随包附带：`sing-box` 由 feed 提供（`+sing-box`，`>= 1.15.0-alpha13`），由固件的包管理器安装与升级，插件只负责生成配置、接管数据面与提供界面。

订阅只需导入一次。后端把订阅归一为 Clash `config.yaml`（仅作中间格式），再结构化转换为 sing-box 原生 JSON（节点、组、规则、DNS、TUN、LAN DNS 入站）。生成结果在应用与启动前都过 `sing-box check`，被拒绝的配置不会覆盖正在工作的内核。

## 功能亮点

### 双界面

| 界面 | 入口 | 组成 |
| --- | --- | --- |
| **原生 LuCI 应用**（Client-side MVC） | 服务 → FlClash | 客户端设置 / 订阅与配置 / 高级设置 / 服务状态 四视图 |
| **HTML5 WebUI** | `http://<路由器IP>:9098/flclash/` | 仪表盘 / 代理 / 配置 / 连接 / 工具，与 LuCI 共享同一后端 |

**LuCI 四视图**

| 视图 | 主要内容 |
| --- | --- |
| **客户端设置** | 顶部运行状态概览卡（内核/接管状态、版本与端口、API/自启徽标、WebUI 入口）；按「内核设置 / 透明代理 / 局域网访问规则 / WebUI 面板设置」分组，布尔项左文右开关，统一控件宽度，适配桌面、平板与手机（无横向溢出，底部保存栏不遮挡末行）。手动指定节点为跨订阅单一下拉（`<optgroup>` 标注订阅归属，选中其他订阅节点时先自动切换所属订阅再按名称选节点），另有运行模式（`rule` / `global` / `direct`）、透明代理模式（启用代理时默认 TPROXY；`off` / `redirect` / `tproxy` / `tun`）、代理端口范围、IPv6 与 QUIC 策略、监听端口、LAN ACL（`all` / `allow` / `block`，IP·CIDR·MAC）、绕过网段与端口、路由器本机接管、硬件卸载自动关闭、分流 DNS。 |
| **订阅与配置** | 卡片式订阅列表（源地址脱敏、流量进度条、节点/规则/到期/自动更新摘要与行内操作按钮），顶部当前订阅下拉 + 显式应用；支持订阅 URL / 分享链接（`ss` / `ssr` / `vmess` / `vless` / `trojan` / `hysteria` / `hysteria2` / `tuic` / `anytls`）导入、本地导入、自动更新周期、原始 YAML 编辑与校验；订阅卡片直接展示最近一次更新错误。每份订阅保存 `p<id>.yaml` 源与 `p<id>.singbox.json` 离线转换缓存，缓存不预先合并全局 mixin，显式应用时再做最终合并与预检。删除当前使用的订阅会清除残留预选并自动切换到剩余订阅。 |
| **高级设置** | 五个页签：**运行时**（GOMEMLIMIT / GOGC、代理与 Geo 自动更新）、**DNS 引擎**（分流/缓存/规则预设与规则源、查询过滤胶囊开关、DNS 状态与手动解析；机场下发 DoH 独立区块逐条展示、动态列表占位提示）、**混入配置**（`mixin.yaml` 校验/编辑与深合并）、**规则与 Geo**（Geo 规则集与规则检索；sing-box 使用本地 `.srs`）、**快照备份**（创建/下载/恢复/删除/上传）。表单统一分组标题与左文右开关布局，窄屏数据表保持真表格并在卡片内横向滚动；混入配置与快照备份页自动隐藏底部 UCI 保存栏。 |
| **服务状态** | 紧凑状态头卡（内核/接管徽标与服务操作按钮）、「网络连通性」单行测试表与「出口 IP（Cloudflare trace 折叠详情）+ 版本与更新」组合列、三列定宽徽标对齐的环境体检与内存条形卡、结构化实时日志（手机端工具栏紧凑网格排布）。覆盖站点连通性测试、双栈出口 IP 与归属、内核版本与门槛、环境体检（kmod/TUN/IPv6/CA/时钟/fw4/dnsmasq/tmpfs）、内核关键端口占用预检（mixed/redir/tproxy/DNS 被占用时写 `daemon.warn`）、结构化实时日志（常规直连重试按 WARN 呈现），以及 Dashboard/WebUI 免密跳转。 |

**HTML5 WebUI 工具页**包含 DNS 查询 / DNS 引擎 / 日志 / 规则 / 设置 / 备份与恢复 / 配置混入 / 访问控制。全站 13 个页面统一适配 PC、平板与手机：手机底部导航包含仪表盘 / 代理 / 配置 / 连接 / 工具五个直达入口与自适应滑块；节点卡片固定底部来源行与测速按钮，配置卡片为等高网格与底部操作行；连接与 DNS 审计表在手机端采用双行信息布局、桌面端限高吸顶滚动，规则表手机端双行展示完整规则；网络诊断表单与设置开关行窄屏不挤压折行，混入/YAML 编辑器保留充足高度，弹窗抽屉自适应底部与右侧两种形态。DNS 引擎页分组展示机场 DoH、规则预设说明与运行错误，长 URL 自动折行并缓存轮询渲染结果；代理页保留策略组标签（仅作筛选，不阻断点击）并标注节点所属订阅，支持按订阅过滤与跨订阅直接点选节点。

### 数据面与透明接管

- **三种接管路径统一收敛**：默认 TPROXY（TCP + UDP），兼容 REDIRECT / TUN，由 Rust 规则引擎（`flclash-api --rules sync`）幂等收敛；硬件卸载按原值快照并还原；核心异常退出自动清理残留。
- **失败即回滚**：`apply_plan` 先用 `nft -c` 校验候选规则集，通过后才删除旧表并落新表，避免规则集不兼容时先删后失败导致「无代理规则空窗」；TPROXY 的 `fwmark` 规则加不上则整体回退（否则表现成完全断网）；nft 落表失败会同步做 `dns_off`，不留指向死监听器的劫持。
- **归属判定**：清理只删自己的 `table inet flclash`，且在其他内核（`table 2022` / `Meta` / `inet sing-box`）存在时只做增量更新，不误杀别人的规则。
- **WAN 侧收口**：`fw4` include 永久拒绝非 LAN 访问 `7892/7893/7894/7895/1053/1055/9098`；`webui.wan_access=0` 时 `flclash-api` 绑定 LAN 地址（自动剥离 CIDR 掩码，无 LAN 地址则 `127.0.0.1`），不监听 `0.0.0.0`，WAN 开关打开后才绑定全部接口；实际监听地址写入 `/var/run/flclash/api.listen`，rpcd 适配器据此寻址。`main.allow_insecure=1` 启动时输出 TLS 校验风险告警。
- **`sysupgrade` 保留**：订阅、mixin、`api.secret`、UCI 与 Geo 规则集跨升级保留。

### DNS 与故障自愈

| 机制 | 说明 |
| --- | --- |
| **原生 DNS 引擎** | dnsmasq 指向 `:1055` 的 Rust/Tokio 引擎；引擎完成国内/国外分流、缓存、规则订阅、广告/AAAA 屏蔽、ECS 与故障转移，代理域名仍转发核心 `:1053` 以保留代理分流（内核固定 Redir-Host，Fake-IP 已禁用）。dnsmasq 的 `strict-order` 原生上游是第二层兜底；其 DoH 上游按 IP、DoT 上游按 853 端口在 OUTPUT mangle 标记为核心出站，绕过本机代理接管，避免域名型 DoT 上游被重定向。 |
| **国内上游优先与连接池** | 国内上游默认优先腾讯 DoT `tls://dot.pub`（独占 300ms 优先窗口，超时或失败再并发回退 `223.5.5.5` / `doh.pub`）；DoT 上游复用持久 TLS 连接池（每上游 key 最多 4 条、空闲 25 秒回收，连接被服务端关闭时自动重建重试）。 |
| **缓存硬上限 2 分钟** | 引擎对每条应答的新鲜 TTL 与乐观（stale）窗口合计强制钳制在 120 秒内，并对 dnsmasq 下发 `min-cache-ttl=0` / `max-cache-ttl=120` / `use-stale-cache=0`，覆盖固件默认的 1 小时陈旧缓存。CDN 失效 IP 最多驻留 2 分钟即刷新，避免上游已移除的节点仍被 `DIRECT` 出站反复拨号并刷 `i/o timeout`。 |
| **直连超时 IP 自动剔除** | 日志跟随器解析 sing-box 的 DIRECT 拨号超时日志，逐个提取 `dial tcp` 后的目标 IP（含 `no route to host` / `network is unreachable`，不含 `connection refused` 与代理拨号），记入短期失效表（`dns.failed_ip_ttl`，默认 300 秒）。DNS 引擎在返回应答（直连、缓存命中、后台刷新）前，若该域名还存在健康的 A/AAAA 记录，则从 wire 报文移除失效地址并重算各段计数（重建时解压所有名称压缩指针）；全部地址失效则原样返回，避免解析成空应答。 |
| **直连失败 IP 代理逃生** | 失效 IPv4 按 TTL 动态加入 nft `failed_direct_v4` 集合，LAN 发往该地址的 TCP 80/443/8080/8443 流量重定向到独立 `escape-in` 入站，由 sing-box 直接交给当前代理组兜底（不重启内核、不等待 DNS 缓存过期）。对反复出现的直连 `connection refused`，按 `(IP, 端口)` 计数，60 秒内达 3 次后以 120 秒退避 TTL 加入集合，单次 RST 不会误伤正常地址。元素到期自动移出，直连恢复后自动回到直连路径；TUN 与 `direct` 运行模式不受影响，TPROXY 通过独立 nat prerouting 链实现同样的 TCP 逃生。 |
| **上游瞬断风暴熔断** | 30 秒内出现 12 个不同直连目标超时时判定为上游/WAN 整体中断：立即清空内存失败 IP 表与 nft 逃生集合，并暂停记录/过滤 60 秒，避免断网期间污染直连路径。状态接口提供 `failed_direct_outage_seconds` 字段。 |
| **节点地址解析** | 订阅自带的 `proxy-server-nameserver` 只用于解析**当前订阅**的节点域名，直连、不经代理，避免「解析节点依赖节点」的循环；端点主机名由国内 DNS 引导。订阅未提供时使用国内/直连 DNS 兜底，且绝不借用其它订阅的解析器或缓存。 |
| **规则源下载** | 在线规则源下载附带 `User-Agent`；直连失败会等待本地 mixed 端口就绪后经代理最多重试 3 次，错误摘要保持中文短句。 |
| **拦截与 IPv6 应答** | 广告/拦截、`block_qtypes`、`block_aaaa` / `ipv6_off`、`prefer_v4` 的合成应答统一为带 root SOA（TTL=60）的空 `NOERROR`（NODATA），避免 NXDOMAIN 触发客户端 HTTPDNS 回退、搜索后缀补全与无 SOA 时的密集重查；多段 `*.lan` 搜索后缀泄漏（如 `*.qq.com.lan`）在引擎内直接本地应答。代理 `ipv6=off` 时自动对 AAAA 返回带 SOA 的 NODATA（审计标签 `ipv6-off`，不改用户 `block_aaaa` 开关值），nft `v6_block` / `v6_output_guard` 兜底规则使用 `reject with icmpv6 type admin-prohibited`，让残留 IPv6 缓存的客户端毫秒级回退 IPv4。 |

### 订阅、规则与诊断

- **订阅切换与出口校验**：`POST /profiles/{id}/apply` 属于显式操作，候选配置先经预检，旧配置备份到 `/etc/flclash/config.yaml.last-good`；核心享有最多 45 秒预热，切换不会因 controller 冷启动慢而自动回滚。切换后经 mixed 端口实测外网连通性，失败不自动回滚（保持强制切语义），但写入带 `profile.apply` 分类的告警并指明回退路径。若旧的预选节点在新订阅中已不存在（策略组名或节点名变化），预选会被自动清除，避免每次启动都报「策略组不存在」。删除当前激活订阅返回 `202 {taskId}`：先清预选再自动应用剩余的第一份订阅。
- **规则优先级**：`mixin.yaml` 的 `rules` 在合并时前置于订阅规则；固定层仍注入 `GEOSITE,cn,DIRECT` 兜底，但只插在**显式 DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/DOMAIN-REGEX/DOMAIN-SET 规则之后**，因此 `rules: [ {DOMAIN-SUFFIX,googlevideo.com,节点选择} ]` 这类手写覆盖可以真正生效；广义 `GEOSITE` / `GEOIP` / `MATCH` 代理规则仍位于 CN 兜底之后，避免订阅中的宽泛规则误吞国内流量。全局 mixin 中指向当前订阅不存在出口的 `rules` 仅在本次应用时自动跳过并发布 `config.mixin.skipped` 事件（不改写 `mixin.yaml`，切回原订阅仍恢复生效），不阻断切换订阅，也不影响其他订阅的后台更新、导入和离线缓存生成；订阅自身规则的出口校验保持严格。
- **广告屏蔽预设**：`rule_preset=plus` / `full` 的预设来源中 `block` 类别只在开启「启用广告屏蔽」（`dns.block_ads=1`）时加载；用户手动填写的 `rule_block` 始终生效。
- **连通性诊断增强**：节点域名保留在运行配置中，由 sing-box 通过机场私有 DoH 在拨号时按 TTL 重新解析（`ipv6-prefer` 节点仅在 IPv6 开启时使用 `prefer_ipv6`；`main.ipv6=0` 时忽略该标签，所有节点出站强制 `ipv4_only`）；节点卡片显示解析出的地址族与主机地址，`ipv6-prefer` 节点超时时直接提示「IPv6 出口?」。环境体检新增 `ipv6_egress` 探测（只读访问公共 IPv6 anycast），出口不通时给出与 `ipv6-prefer` 节点的关系说明。日志按 `dial-ipv6 / dial-ipv4 / dns-ipv6 / dns / node-error` 分类，日志页可按类型过滤。
- **日志与系统稳定性**：
  - 256 KiB 日志环（LuCI 原始日志页 `/logs/raw`）接收 `record_core_log` 已按 15 秒窗口折叠并脱敏的控制器核心日志（标签 `flclash-core`）；syslog 只收 `flclash-api` 自身日志，init.d 核心实例默认 `stdout 0` / `stderr 0` 不向系统 syslog 直写原始输出（需要时可通过 `main.core_log_syslog='1'` 切回）。常规直连重试按 WARN 呈现，避免挤占系统日志。
  - 日志默认按北京时间显示完整日期与时间，最新一行在最上面；冷启动时内置 SNTP 兜底校时（依次查询 `ntp.tencent.com`、`time.cloudflare.com`、`ntp.aliyun.com`），仅在时钟明显偏差时写入系统时间，校时结果按 INFO/WARN 分类写入日志而不计入 ERROR；常规时钟漂移交给系统 `sysntpd` 维护。
  - `/traffic` 与 `/logs?level=info` 使用进程内 `reqwest` 流式采样（强制 `.no_proxy()`，Bearer Secret 仅驻留内存），不生成临时鉴权文件、不派生 `curl` 子进程。
  - `sync_proxy` 与 `converge.sh` 错开 30 秒、同为 60 秒周期；`/connections` 在无 WebSocket 订阅者时降至 8 秒、`/status` 降至 3 秒；服务重启后的延迟收敛带 generation 栅栏重试，透明接管恢复窗口约 10 秒。
  - dnsmasq 重启统一经跨进程文件锁（`/var/run/flclash/dnsmasq-restart.lock`）与 10 秒冷却，冷却期内的变更写入 `pending` 标记由后续 converge 补做；重启前等待在途 DHCP 探测（最长 4 秒）自然完成；健康判定同时核验 TCP 53、UDP 67 与运行配置 IPv4 `dhcp-range`，缺失时串行做一次带 45 秒冷却的有界自愈重启（不修改用户 `force` 等 UCI 配置，可通过 `flclash.proxy.dhcp_guard='0'` 关闭）。
  - 订阅更新由后端统一执行：手动「全部更新」与自动更新都会逐条写入带 `profile.update` / `profile.auto` 分类的日志，可在日志页按「订阅更新」筛选；批量更新采用有限并发一次完成并实时上报任务进度。代理启用状态以 `proxy.enabled` 为准，旧配置若把运行模式误写入 `proxy.mode`，UBUS 与 LuCI 状态页会自动回退为 `tproxy` 显示。
- **诊断包脱敏**：公共 DNS 地址保持可读；机场私有 DNS、节点 `server` 域名/IP、订阅与节点链接按上下文脱敏，并清理 URL userinfo、查询凭据以及路径中的 UUID/长 token；已识别的机场主机会在后续日志中一并替换，避免同一域名或 IP 从连接日志再次泄露。

## 界面预览

<details>
<summary>展开查看界面截图（来自较早版本，仅作界面风格参考，具体布局以当前版本为准）</summary>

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

### 1. 安装

从 [Releases](https://github.com/LianXia233/luci-app-flclash/releases) 下载与设备架构、固件匹配的包：

| 固件 | 包格式 | 文件示例 |
| --- | --- | --- |
| ImmortalWrt 25.12 / SNAPSHOT | `.apk` | `..._aarch64_cortex-a53_immortalwrt-*.apk` |
| OpenWrt 25.12.x | `.apk` | `..._x86_64_openwrt-25.12.apk` |
| OpenWrt 24.10.x / 23.05.x | `.ipk` | `..._aarch64_cortex-a53_openwrt-24.10.ipk` |

```sh
# 先确认 feed 里的内核满足版本门槛（>= 1.15.0-alpha13）
apk info -e sing-box && sing-box version
# 或： opkg list-installed | grep sing-box

apk add --allow-untrusted ./luci-app-flclash_*.apk
# 或
opkg install ./luci-app-flclash_*.ipk
```

> 包已声明 `+sing-box (>=1.15.0_alpha13)` 依赖，包管理器会一并安装/校验。apk 由构建 SDK 签名，公钥不在设备默认信任库，首次安装需 `--allow-untrusted`。

从 1.x 升级：直接安装新包即可。`uci-defaults` 会移除已废弃的 `core_type` / `core_mode`，保留订阅、mixin 与 `api.secret`；旧 `/usr/bin/mihomo` 若存在会在下次升级时由包管理器清理。

### 2. 服务实例

| procd 实例 | 开机自启 | 说明 |
| --- | --- | --- |
| `api` | ✅ | WebUI + Rust 后端（`9098`） |
| `core` | 由 `flclash.main.enabled` 决定 | sing-box；默认不自启 |
| `converge` | ✅ | 60 秒收敛循环（接管自愈） |

### 3. 首次配置

1. 进入 LuCI → **服务 → FlClash**。
2. 启动内核并导入订阅（订阅 URL 或分享链接）。
3. 在「客户端设置」选择接管模式（默认 TPROXY）、IPv6 / QUIC 策略与 LAN ACL。
4. 生成 WebUI 登录密钥，点击**保存并应用**。
5. 在「服务状态」运行连通性测试与环境体检；也可打开 `:9098/flclash/` 使用 WebUI。

## 架构

```text
浏览器 ─► LuCI（client / profiles / advanced / status）
       └► rpcd ubus 对象 flclash（luci.flclash，ACL 收口 + 输入校验）
             ├─ UCI 读写（flclash.main/proxy/dns/api/webui/update）
             ├─ /etc/init.d/flclash（core + api + converge 三实例）
             └─ curl(0600 secret) → 127.0.0.1:9098/flclash/api/*
                                        └─ flclash-api（Rust/Tokio）
                                              ├─► 127.0.0.1:9097 sing-box clash_api
                                              ├─► Rust rules engine（nft / 策略路由 / fw4 include）
                                              └─► Rust DNS engine（:1055 → 国内 DoH / 核心 :1053 / 国外 DoH）

浏览器 ─► http://<IP>:9098/flclash/    静态 WebUI（与 LuCI 共享同一后端）
```

| 组件 | 路径 | 说明 |
| --- | --- | --- |
| sing-box | `/usr/bin/sing-box` | **feed 包提供**，非本包文件；`>= 1.15.0-alpha13` |
| Rust 后端 | `/usr/bin/flclash-api` | REST + WS + 静态 WebUI + 原生 HTTPS（rustls/webpki-roots） |
| procd 服务 | `/etc/init.d/flclash` | `core` / `api` / `converge` |
| 规则/DNS 引擎 | `flclash-api --rules` | 三态收敛、ACL、DNS 接管、offload 守护、残留清理 |
| DNS 引擎 | `flclash-api` 内置 `dnsengine` | `:1055` UDP/TCP；分流、缓存、规则、审计、故障转移 |
| 环境预检 | `flclash-api --rules preflight` | kmod / TUN / IPv6 / CA / 时钟 → `/var/run/flclash/preflight.env` |
| LuCI | `htdocs/…`、`root/usr/share/{luci,rpcd}` | 原生多视图 + ACL + ubus |
| WebUI | `/www/flclash/` | HTML5 |
| UCI | `/etc/config/flclash` | 唯一 conffile |

### 端口

| 端口 | 绑定 | 用途 |
| --- | --- | --- |
| `9097` | `127.0.0.1` | sing-box `clash_api` |
| `7892` | `*` | mixed HTTP/SOCKS |
| `7893` | `*` | REDIRECT TCP |
| `7894` | `*` | TPROXY TCP/UDP |
| `7895` | `*` | REDIRECT 直连失败 IP 代理逃生 |
| `1053` | `*` | 内核 DNS |
| `1055` | `*` | 原生 DNS 引擎（dnsmasq 唯一上游） |
| `9098` | `0.0.0.0`（WAN 关闭时绑定 LAN 地址） | `/flclash/api` + `/flclash/` |

接管时 `allow-lan` 被强制为 `true`（REDIRECT 的目的地址是接口地址），因此 WAN 侧必须由 fw4 include 收口。

## 防火墙规则

两套数据面，同一份策略：

| 维度 | REDIRECT / TPROXY | TUN |
| --- | --- | --- |
| nft 归属 | 插件自建 `table inet flclash` | sing-box 自建 `table inet sing-box`（`auto_redirect`） |
| 链 | `prerouting_dns`(nat,-10)、`prerouting_tcp`(nat,+10) 或 `prerouting_tcp_tproxy`(filter,mangle-10)、`prerouting_udp`(filter,mangle-10)、`output_tcp`(nat,-10)、`v6_block` / `v6_output_guard` | 插件不写劫持链，只保留 `output_tcp` 与 IPv6 泄漏守卫 |
| LAN 范围 | `iifname { <ubus 探测到的 LAN 接口> }` | TUN 的 `route_exclude_address` + `bypass` 规则 |
| ACL | nft `accept`（block）/ 反向集合（allow） | sing-box `bypass` 预匹配（`source_ip_cidr` / `source_mac_address` + `find_neighbor`） |
| 绕过 | `bypass_cidr` / `bypass_port` → `accept` | 同名字段 → `{"action":"bypass"}` |
| 端口范围 | `tcp/udp dport { … }`（`port_mode`） | `{"port":[…],"invert":true,"action":"bypass"}` |
| 本机流量 | `output_tcp`：CORE_MARK / 回包 / 私网 / SSH / 回环端口豁免后 `redirect` | sing-box 自管 `auto_route`，插件仍保留 `output_tcp` 供 mark 兜底 |
| IPv6 | `proxy` 双栈 / `off` 下发 `drop` 链 / `direct` 不劫持 | 同上，另加 TUN 地址族 |

关键点：

- **`bypass` 是内核级排除**。它只在 Linux + `auto_redirect` 下生效，命中时包根本不进 sing-box 用户态，等价于 nft 的 `accept`，但省掉一次内核/用户态拷贝。在 REDIRECT / TPROXY 下没有 `auto_redirect`，规则被内核跳过，由 nft 决定。
- **端口策略默认 `all`**（放行全部端口）；`common` 只放行 80/443/8080/8443，并把 `port_list` 之外的端口在预匹配阶段排除。`53` 不进 `common`：filter/mangle 优先级高于 nat，劫持 53 会抢在 DNS 引擎之前；`22` 由 SSH 豁免单独处理。
- **失败即回滚与表归属判定**：见[数据面与透明接管](#数据面与透明接管)。

## 配置项

配置文件 `/etc/config/flclash`，包含 `main` / `probe` / `proxy` / `dns` / `api` / `webui` / `update` 七个 section。

### main · 内核与常规

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `main.enabled` | `0` | 是否自启核心 |
| `main.mode` | `rule` | `rule` / `global` / `direct`（转换期烘焙进路由表） |
| `main.mixed_port` | `7892` | 混合代理端口 |
| `main.interrupt_connections` | `1` | 切换节点/分组时是否中断已有连接 |
| `main.core_log_syslog` | `0` | 设为 `1` 时将核心原始输出转发到系统 syslog |

### probe · 探针

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `probe.concurrency` | `8` | 异步探针并发数（最大 16） |
| `probe.timeout_ms` | `5000` | 探针默认超时（毫秒） |

### proxy · 透明代理与 ACL

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `proxy.mode` | `off` | `off` / `redirect` / `tproxy` / `tun`（启用代理时默认提升为 `tproxy`） |
| `proxy.port_mode` | `all` | `all` / `common` / `custom` |
| `proxy.port_list` | – | `custom` 时的端口列表 |
| `proxy.ipv6` | `proxy` | `proxy` / `off` / `direct` |
| `proxy.quic` | `proxy` | `proxy` / `reject` / `bypass` |
| `proxy.acl_mode` | `all` | `all` / `allow` / `block`（两种数据面都生效） |
| `proxy.local_takeover` | `1` | 路由器自身 TCP 出站接管 |
| `proxy.auto_disable_offload` | `1` | 接管期间关闭硬件卸载并按快照还原 |
| `proxy.dhcp_guard` | `1` | 设为 `0` 关闭 LAN DHCPv4 健康自愈 |

### dns · 原生 DNS 引擎

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `dns.guard_port` | `1055` | 原生 DNS 引擎监听端口 |
| `dns.engine_mode` | `compat` | `compat` / `safe` |
| `dns.foreign_via` | `core` | `core`（经 sing-box DNS）/ `direct`（直连 `foreign_dns`） |
| `dns.rule_preset` | `loyalsoldier` | `none` / `loyalsoldier` / `full` / `plus`（`plus` = Loyalsoldier direct+GeoX CN 并集 + block；预设 `block` 源仅在 `dns.block_ads=1` 时加载，手动 `rule_block` 始终生效） |
| `dns.rule_update_hours` | `12` | 在线 DNS 规则自动更新间隔（小时） |
| `dns.cache_size` | `20000` | 缓存条数 |
| `dns.cache_lazy_ttl` | `120` | 乐观缓存时长（秒），硬上限 120；新应答 TTL 与陈旧窗口合计不超过 2 分钟，避免失效 CDN IP 长期驻留导致 `DIRECT` 拨号超时 |
| `dns.failed_ip_ttl` | `300` | 直连超时 IP 过滤时长（秒，上限 3600，0 关闭）；同域名还有健康 A/AAAA 记录时剔除失效地址 |
| `dns.block_qtypes` | `1` | 屏蔽非主流/冗余查询类型 |
| `dns.block_aaaa` | `0` | 屏蔽 AAAA 记录 |
| `dns.block_ads` | `0` | 广告规则源开关 |
| `dns.prefer_v4` | `0` | 有 A 记录时不返回 AAAA |
| `dns.ecs` | – | 国外查询的 EDNS Client Subnet |

### api / webui / update

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `api.require_secret` | `1` | 缺失/过短 secret 时拒绝启动 API |
| `webui.wan_access` | `0` | 是否允许 WAN 侧访问 WebUI/API |
| `update.geo_auto_update` | `1` | Geo/.srs 自动更新开关 |
| `update.geo_update_hours` | `24` | Geo/.srs 自动更新间隔（小时） |

## API 总览

`flclash-api` 在 `9098` 暴露 `/flclash/api/*`（REST + WebSocket），LuCI 的 rpcd 对象只做校验与转发。

| 分类 | 方法与路径 |
| --- | --- |
| **公开 / 实时** | `GET /version`（免鉴权） · `GET /ws`（WebSocket，支持 token/header 鉴权） |
| **状态与服务** | `GET /status` `/core` `/core/capabilities` `/memory` `/system/proxy` `/diagnostics` `/ws/stats` · `POST /service/{action}` `/ipinfo/refresh` |
| **配置** | `GET /config` `PUT/PATCH /config` `POST /config/validate` · `GET /mixin` `PUT/PATCH /mixin` · `GET /client/allow-insecure` `PUT /client/allow-insecure` · `GET /tasks` `/tasks/{id}` |
| **透明代理与 ACL** | `GET /proxy` `PUT /proxy/mode` `POST /proxy/{action}` · `GET /proxy/acl` `PUT /proxy/acl` |
| **订阅** | `GET /profiles` · `POST /profiles/import` `/profiles/import-local` `/profiles/update-all` `/profiles/{id}/apply` `/profiles/{id}/update` · `PATCH/PUT/DELETE /profiles/{id}` · `GET/PUT /profiles/{id}/raw` |
| **代理组与探针** | `GET /proxies` `POST /proxies/select` `/proxies/delay` `/proxies/group-delay` · `GET /node-catalog`（各订阅 id/名称/active 及其节点名列表，供跨订阅直选） · `GET /probe/capabilities` · `POST /probe/batch` `/probe/cancel` `/probe/direct` |
| **规则与连接** | `GET /rules` `/providers/proxies` · `POST /providers/proxies/{name}/update` · `GET /connections` `DELETE /connections/{id}` · `GET /logs` `/logs/raw` `POST /logs/clear` |
| **备份与 Geo** | `GET/POST /backup` `GET /backup/download/{name}` `DELETE /backup/{name}` · `POST /backup/restore` `/backup/upload` · `GET/POST/PUT /system/geo`（只更新/配置 Geo/.srs；内核随 feed 升级） |
| **DNS 与 DNS 引擎** | `GET /dns/config` `/dns/resolve` `/dns/queries` · `POST /dns/flush` · `GET /dns/engine`（状态、缓存、上游、规则、审计计数） · `GET /dns/engine/queries`（查询审计环，支持 `limit` / `q`） · `POST /dns/engine/flush` `/dns/engine/reload` `/dns/engine/rules/update` `/dns/engine/config` · `GET /dns/engine/resolve` |

说明：

- `DELETE /profiles/{id}` 删除当前激活订阅时返回 `202 {taskId}`：先清预选，再自动应用剩余的第一份订阅。
- `POST /proxies/select` 的 `group` 可留空：后端按节点名自动定位包含它的 selector。
- 订阅切换为显式操作，候选配置先经预检，旧配置备份到 `/etc/flclash/config.yaml.last-good`；不会因内核冷启动慢而自动回滚，需要回退时用该备份恢复。
- `/core` 只报告状态（`source=feed`、`singbox_version`、`version_ok`）；内核由包管理器负责，没有 `/core/switch` 与 `/core/update`。

## 构建与验证

CI 的 `rust-tests` 作业会下载与依赖同版本的 sing-box 二进制，把转换器的四种输出交给 `sing-box check`（含现场编译的 `.srs`），schema 回归在合并前就会失败，而不是在路由器上。

| 环节 | 策略 |
| --- | --- |
| `flclash-api` | 官方 Rust SDK（`rustup` + `rust-std` musl、`rust-lld`）交叉编译，`cargo test --locked` 作为发布门槛；覆盖 `aarch64-unknown-linux-musl` 与 `x86_64-unknown-linux-musl` |
| sing-box | CI 不下载内核、不打 `MIHOMO_*` / `SINGBOX_VERSION` 产物；包只声明 feed 依赖 |
| 包组装 | OpenWrt / ImmortalWrt SDK 只做 assemble / sign（25.x 为 `.apk`，23.05 / 24.10 为 `.ipk`），`Build/Compile` 只生成 `.lmo` |
| Geo | CI 只取 `geoip-cn.srs` / `geosite-cn.srs`；不再打包 Clash `.dat` / `.metadb`（省约 30 MB） |
| Actions | 全部使用 Node 24 原生版本（`checkout@v7`、`upload-artifact@v7`、`download-artifact@v8`） |

本地验证：

```sh
cd flclash-api && cargo test --locked
for f in ../luci-app-flclash/root/www/flclash/js/*.js \
         ../luci-app-flclash/root/www/flclash/js/views/*.js \
         ../luci-app-flclash/htdocs/luci-static/resources/view/flclash/*.js; do
  node --check "$f"
done
sh -n ../luci-app-flclash/root/etc/init.d/flclash
```

## 故障排查

常用检查命令：

```sh
# 服务与关键进程
/etc/init.d/flclash status
pidof flclash-api sing-box dnsmasq
logread | grep -E 'flclash|sing-box|dnsmasq' | tail -n 80

# 规则/DNS 接管与环境预检
flclash-api --rules preflight
nft list table inet flclash
ip rule show

# DNS 引擎状态、失败直连记录与缓存
SECRET="$(cat /etc/flclash/api.secret)"
curl -s -H "Authorization: Bearer $SECRET" http://127.0.0.1:9098/flclash/api/dns/engine
curl -s -X POST -H "Authorization: Bearer $SECRET" http://127.0.0.1:9098/flclash/api/dns/engine/flush
curl -s -X POST -H "Authorization: Bearer $SECRET" http://127.0.0.1:9098/flclash/api/dns/engine/rules/update
```

| 症状 | 排查方向 |
| --- | --- |
| **QQ / 图片加载慢** | 先看 WebUI「工具 → DNS 引擎」的 `failed_direct_ips` 与规则下载错误；清空缓存并触发规则更新。若日志仍有 `outbound/direct` 拨号超时，检查 TPROXY 逃生集合 `failed_direct_v4` 是否生效，以及 `dns.failed_ip_ttl` 是否为 `0`。 |
| **规则更新报错** | 下载失败时会先直连、等待本地 mixed 端口后经代理重试最多 3 次并给出中文短句；持续失败时检查规则源可达性、mixed 端口 `7892` 与系统时间。 |
| **DNS 不解析 / dnsmasq 异常** | 确认 `1055` 由 `flclash-api` 监听且 dnsmasq 运行、UDP 67 与 IPv4 `dhcp-range` 正常；部署或重载后优先 `killall -HUP dnsmasq` 平滑重载，若进程缺失再执行 `/etc/init.d/dnsmasq start`，避免测试期间 DNS 短暂中断。 |
| **核心启动失败** | 查看服务状态页的环境体检与关键端口占用预检（mixed / redir / tproxy / DNS）；确认 `sing-box` 版本满足门槛，并用 `flclash-api --rules preflight` 检查 kmod / TUN / IPv6 / CA / 时钟。 |
| **日志脱敏** | 贴日志或诊断包前先确认机场私有 DNS、节点域名/IP、订阅链接与 token 已脱敏；公共 DNS 与常规 IP 无需处理。 |

## 兼容性与限制

| 项目 | 说明 |
| --- | --- |
| **架构** | `aarch64_cortex-a53`、`x86_64`（CI 覆盖 ImmortalWrt 25.12/SNAPSHOT、OpenWrt 25.12/24.10/23.05） |
| **内核** | 只支持 sing-box ≥ `1.15.0-alpha13`（feed 包）。mihomo 配置不再能直接运行，导入的 Clash 订阅会转换为 sing-box 文档 |
| **TUN 协议栈不可选** | 1.15 内置单一协议栈，`stack` 弃用、1.17 删除；插件不再输出该键，UI 也不再提供选择（`gvisor` / `system` 的差异在这个版本已无意义） |
| **Fake-IP 已禁用** | 内核固定 Redir-Host，避免核心重启/下游缓存导致合成地址残留；域名分流由引擎与 sniffer 完成 |
| **`runtimeMode` 不可切换** | sing-box 的 clash_api 没有 global/direct 运行期开关，`main.mode` 在转换时烘焙；改模式需要重新应用配置 |
| **本机 UDP 未接管** | `output_tcp` 只处理路由器自身 TCP；本机发出的 QUIC/UDP 走直连。下挂设备的 UDP 由 `prerouting_udp` 接管 |
| **不提供内核在线更新** | 内核由包管理器负责，插件只做版本门槛检查 |

## 目录结构

```text
luci-app-flclash/
├── Makefile                     # 单包定义 + feed 依赖
├── htdocs/luci-static/resources # 原生 LuCI 四视图 + rpcd/ubus 封装
├── po/                          # 中文翻译
└── root/
    ├── etc/{config,init.d,uci-defaults,capabilities}
    ├── lib/upgrade/keep.d       # 订阅/密钥/Geo 保留
    ├── usr/libexec/flclash/     # proxy-rules / converge / preflight / service-core
    ├── usr/share/{luci,rpcd}
    └── www/flclash/             # HTML5 WebUI
flclash-api/                     # Rust 后端 + dnsengine + 规则引擎 + 转换器
docs/                            # 截图与探针引擎说明
```

## 更多文档

- [AGENT.md](AGENT.md) — 协作者与 AI 代理速查手册：架构红线、构建校验、界面约定、i18n 与真机验证
- [docs/PROBE_ENGINE.md](docs/PROBE_ENGINE.md) — Rust 原生异步探针引擎实现说明
- [LICENSE](LICENSE) — GPL-3.0-only
