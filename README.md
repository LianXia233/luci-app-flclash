<div align="center">

# FlClash for OpenWrt / ImmortalWrt

**单包 APK/IPK · sing-box 默认 + 官方 MetaCubeX/mihomo 双内核 · Rust 原生规则/DNS 引擎 · 原生 LuCI 多视图 + HTML5 WebUI**

<a href="https://github.com/LianXia233/luci-app-flclash/releases"><img alt="version" height="20" src="https://img.shields.io/badge/version-1.9.4-0f766e?style=flat-square"></a>
<a href="LICENSE"><img alt="license" height="20" src="https://img.shields.io/badge/license-GPL--3.0--only-0f766e?style=flat-square"></a>
<a href="#兼容性与限制"><img alt="arch" height="20" src="https://img.shields.io/badge/arch-aarch64__cortex--a53%20%7C%20x86__64-0891b2?style=flat-square"></a>
<a href="https://github.com/LianXia233/luci-app-flclash/actions/workflows/build-apk.yml"><img alt="CI" height="20" src="https://img.shields.io/github/actions/workflow/status/LianXia233/luci-app-flclash/build-apk.yml?style=flat-square&label=CI"></a>
<a href="https://github.com/LianXia233/luci-app-flclash/actions/workflows/gitleaks.yml"><img alt="gitleaks" height="20" src="https://img.shields.io/github/actions/workflow/status/LianXia233/luci-app-flclash/gitleaks.yml?style=flat-square&label=gitleaks"></a>

[功能](#功能) · [近期亮点](#近期亮点1642) · [快速开始](#快速开始) · [架构](#架构) · [透明代理](#透明代理状态机) · [配置](#配置项) · [API](#api-总览) · [构建](#构建) · [CI 与发布](#ci-与发布) · [兼容性](#兼容性与限制)

</div>

---

FlClash 的 OpenWrt 移植（1.6+，1.9 起默认 sing-box）：把**官方 [SagerNet/sing-box](https://github.com/SagerNet/sing-box)（默认内核）**与**官方 [MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo) 内核**、**Rust/Tokio API 桥与原生规则/DNS 引擎**、**原生 LuCI 多视图应用**与可选 **HTML5 WebUI** 装进**一个包**（OpenWrt 25.x / ImmortalWrt 为 `.apk`，23.05 / 24.10 为 `.ipk`）。

订阅只需导入一次。桥接将订阅归一为 mihomo `config.yaml`；使用 sing-box 时再结构化转换为原生 JSON（节点、代理组、规则、DNS、TUN、LAN DNS 入站），混合端口与控制器端口保持不变。转换结果在切换与启动前都会经过 `sing-box check`，被拒绝的配置不会覆盖正在工作的内核。

## 界面

桌面端界面，全部为 1440×900 同尺寸截图：五个 LuCI 页面 + WebUI 仪表盘（默认亮色，右上角按钮按「亮色 → 暗色 → 自动」循环）。

<table>
  <tr>
    <td align="center"><img src="docs/screenshots/luci-status.png" width="660" alt="服务状态"><br><sub>服务状态</sub></td>
    <td align="center"><img src="docs/screenshots/luci-client.png" width="660" alt="客户端设置"><br><sub>客户端设置</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/luci-profiles.png" width="660" alt="订阅与配置"><br><sub>订阅与配置</sub></td>
    <td align="center"><img src="docs/screenshots/luci-node.png" width="660" alt="代理组与节点"><br><sub>代理组与节点</sub></td>
  </tr>
  <tr>
    <td align="center"><img src="docs/screenshots/luci-advanced.png" width="660" alt="高级设置"><br><sub>高级设置</sub></td>
    <td align="center"><img src="docs/screenshots/webui-dashboard.png" width="660" alt="WebUI 仪表盘"><br><sub>WebUI 仪表盘</sub></td>
  </tr>
</table>

## 功能

- **原生 LuCI 应用**（对齐 luci-app-homeproxy 架构，Client-side MVC）：
  - **客户端设置**：总开关、「手动指定节点」（启用代理内核下方，选组 + 选节点即时切换，选自动组交还内核）、内核切换（mihomo / sing-box）、运行模式（rule / global / direct）、透明代理模式（off / redirect / tproxy / tun）、IPv6 策略、QUIC 策略、监听端口、LAN ACL（all / allow / block，IP·CIDR·MAC）、绕过网段与端口、路由器本机接管、硬件卸载自动关闭、分流 DNS（domestic / foreign / bootstrap、Fake-IP / Redir-Host / Mixed）。
  - **订阅与配置**：订阅 URL / 分享链接（ss / ssr / vmess / vless / trojan / hysteria / hysteria2 / hy2 / tuic / anytls）导入、本地导入、自动更新周期、流量与到期展示、配置切换与一键应用、原始 YAML 编辑与校验。每份订阅同时生成 `p<id>.yaml`（mihomo）与 `p<id>.singbox.json`（sing-box），导入 / 更新 / 删除成对处理；导入是离线转换，不要求内核已启用。内核停止时订阅抓取会自动绕过指向已关闭本地代理的 `HTTP(S)_PROXY`，直接走本机出口；`clash://install-config?url=…` 一键订阅链接会自动取出内层 URL。
  - **代理组与节点**：组切换、节点测速（单节点 / 整组）、按延迟排序、目标组智能判定。切换时并行关闭在途连接并清空 fake-ip 缓存，下挂设备的新连接立即走新节点，无需等待或手动刷新。
  - **高级设置**：`mixin.yaml` 深合并编辑与校验预览、DNS 进阶（fallback / direct-nameserver / proxy-server-nameserver / nameserver-policy / fallback-filter / fake-ip-filter）、Rule Providers 状态与单条更新、规则列表检索、快照备份（创建 / 恢复 / 删除 / 上传恢复）、运行时调优（GOMEMLIMIT / GOGC / TUN stack）。
  - **服务状态**：内核 / API / 接管状态实时轮询（`L.Poll`）、常用网站连通性测试（百度 / 哔哩哔哩 / 京东 / 腾讯 / 米哈游 / 完美世界 / Google / GitHub / YouTube / X / Cloudflare，分别显示端到端 TLS/HTTP 真实延迟（非本地代理握手耗时）与真实连接结果）、双栈出口 IP 与归属（出口信息以 `https://www.cloudflare.com/cdn-cgi/trace` 为首选数据源，展示其 `colo` 边缘节点，详情面板默认展开并展示全部原始字段与中文解析；展开或折叠状态在状态轮询重绘时保持不变）、内核与 Geo/`.srs` 版本及在线更新、环境体检（kmod / TUN / IPv6 / CA / 时钟 / fw4 / dnsmasq / tmpfs）、结构化实时日志（512 KiB 文件背衬环形缓存，独立 2.5s 定时刷新并按 `cache_bytes` 变化重绘；正常停止快照到 `/etc/flclash/logring.log`，空环文件作为「已清空」标记，API 重启不会回填旧日志；关键字/来源/级别筛选、连续重复行折叠计数）、「打开 Dashboard / WebUI」快捷入口（免密跳转令牌）。
- **订阅转换**：Clash YAML、base64 节点列表与分享链接自动归一。
- **开关独立**：「启用代理内核」（`flclash.main.enabled`）与「启用代理」（`flclash.proxy.enabled`）互不回写，透明代理模式非 `off` 也不代开内核；关闭内核后状态由 `uci.save()` 暂存持久化，按 Save & Apply 再由 `uci.apply()` 生效。
- **WebUI WAN 开关**：客户端设置 - 访问控制中的「Allow WebUI access from WAN」默认关闭，fw4 input 仅放行 LAN/loopback 访问面板与 API，透明代理关闭时同样生效；开启后 WAN 才可达。UCI apply 经 reload 走独立的 fw4 渲染路径（不占用收敛锁），guard 必定按保存值重建，LAN 路径不受影响。
- **访问控制**：保存即重建 nft 规则（`reapply` 只重建 ACL 链路）。
- **透明代理状态机**：REDIRECT / TPROXY / TUN 三种接管路径由 **Rust 原生规则引擎**（`flclash-api --rules`）统一收敛；硬件流量卸载自动关闭与按原值还原；核心异常退出自动清理残留。开关或模式切换后经 UCI apply 自动清理旧连接并刷新 dnsmasq 缓存，下挂设备立即按新路径解析与接管。
- **Rust 原生 DNS 兜底**：dnsmasq 不再直接指向内核的 `:1053`，而是指向 Rust DNS Guard（默认 `:1055`）。Guard 把查询转发给内核，内核未启动、重启中或返回 SERVFAIL/REFUSED 时自动改用保存的原生上游，局域网 DNS 不再随内核启停而中断；dnsmasq 同时保留 `strict-order` + 原生上游作为第二层兜底。
- **双内核**：节点 DNS 按订阅隔离，优先使用该订阅自己下发的 `proxy-server-nameserver`（RFC8484 DoH）解析 AAAA，并对返回的多个地址做 TCP 探活、选真正连得上的 IPv6 写进 sing-box；机场 DoH 不可达时才回退到 mihomo 实际拨号的端点。部分机场只通过私有 DoH 下发可用 IPv6，系统解析器只有被墙的 IPv4，这一步是 sing-box 能出网的关键。缓存按激活订阅 ID 分键；没有下发机场 DNS 的订阅不会参与该解析，也不会复用其它订阅学到的地址。**sing-box（官方 SagerNet Release 静态 musl，1.9 起随包预装并作为默认内核）**；mihomo（官方 MetaCubeX Release 二进制，`amd64 compatible = GOAMD64=v1`、`arm64 = GOARM64=v8.0`，均为静态 musl）保留用于兼容订阅。切换前 `sing-box check` 预检，失败自动回滚。
- **OpenWrt 兼容**：启动前环境预检（kmod 动态探测 / `/dev/net/tun` / IPv6 禁用降级 / CA 证书 / NTP 时钟 / 磁盘空间），缺模块时给出明确中文提示并阻断无效代理模式，避免配置半生效导致断网。
- **优雅降级**：内核停止时读接口回退到 `config.yaml`，仍可查看状态与保存配置；依赖内核的写操作返回明确的 `503`。
- **`sysupgrade` 保留**：订阅、混入、`api.secret` 与 UCI 配置跨升级保留（`keep.d` + conffiles）。

## 版本说明（1.9.4）

`1.9.4` 让路由模式以 UCI 为唯一真源。`enforce_invariants` 过去从不回写 `mode`，于是 `mixin.yaml` 或订阅里带的 `mode:` 会在 profile apply 时把界面里选的「规则」悄悄翻回「全局」，表现为规则模式怎么开都不生效。现在每次应用配置都会按 `flclash.main.mode` 重写该键，取值非法或缺失时按 `rule` 处理——仓库各处的默认值（UCI、uci-defaults、LuCI 表单、WebUI 兜底）本来就都是 `rule`。

## 版本说明（1.9.3）

`1.9.2` 修复「规则模式下只能访问国内、国外全部不通」的自举死循环。

机场为 `mptcp` 节点下发的 `proxy-server-nameserver` 是唯一知道每个端口真实 peer 的解析器，但它过去既没有被转换成 sing-box 的 DNS 服务器，其地址也按订阅规则被判成境外流量塞进隧道——于是「代理要工作 → 需要解析节点 → 解析节点要走代理 → 代理还没工作」形成闭环，节点拨号全部 `i/o timeout` / `no route to host`，退回系统 DNS 又只能拿到被污染的地址。

现在转换器会把 `proxy-server-nameserver` 的 HTTPS 端点转成 **不带 `detour`、直连** 的 DNS 服务器：

- 保留 URL 里的 DoH 路径（`path`），否则私有 DoH 的 `/<uuid>` 会丢失；
- 它自身的域名用**国内加密解析器**（`nameserver` 的首个 DoH）做 `domain_resolver`，不再绕隧道；
- DNS 规则里置于最前，且**只匹配当前订阅 `proxies[].server` 的域名**，节点名不会泄漏给公共解析器；
- 路由规则在最前面（`sniff` 之后）插入这些端点的 `domain` / `ip_cidr` → `DIRECT`，即使订阅规则把 `GEOIP,CN` 之后的一切都丢给代理，这些端点也走直连；
- 节点出站显式绑定该解析器作 `domain_resolver`：sing-box 拨号时解析出站 `server` 走的是 `domain_resolver` 而不是 DNS 规则，不绑就会退回 bootstrap，拿到的是被污染的地址。

全部由配置推导，不含任何硬编码的机场或 IP。

## 版本说明（1.9.1）

`1.9.1` 对照 luci-app-homeproxy 重做运行时：**Shell 状态机整体迁入 Rust**，默认内核切换为 **sing-box**，DNS 增加独立兜底通道，并修复「关闭内核后陈旧规则不清理」。

- **Shell 9.9% → 约 0.1%（运行时）**：`proxy-rules.sh`（1967 行）、`service-core`、`converge.sh`、`proxy-sync`、`runtime-init.sh`、`preflight.sh`、`stop-all.sh`、`singbox-convert.sh`、`core-update.sh`、`geo-update.sh`、`deploy-watchdog.sh` 全部由 `/usr/bin/flclash-api` 的 Rust 子命令实现，原路径只保留 3 行 `exec` 兼容 shim。UCI 读取改为原生解析（不再每次 sync fork 几十次 `uci get`），nft 规则按签名收敛（稳态不再每 20 秒删表重建），`nft -c` 预校验、`flock` 串行化、`/proc` 探活、`ubus` LAN 识别均无 Shell 依赖。
- **DNS 兜底与回退（修复 DNS 不可用）**：新增 Rust **DNS Guard**（默认监听 `0.0.0.0:1055`，同时绑定 `[::]:1055`，UDP/TCP 双栈）。dnsmasq 只指向 Guard，Guard 先转发内核 DNS；内核未监听、重启中、超时或返回 SERVFAIL/REFUSED 时，自动按顺序重试保存的原生上游（AdGuard/unbound 等存活的本机解析器会保留），最后还有内置 `223.5.5.5/119.29.29.29` 兜底。dnsmasq drop-in 使用 `strict-order`，Guard 整体失效时仍能回退原生上游；即使 Guard 处于 disabled（切换/停止中的旧 drop-in 仍可能把查询送进来）也只跳过内核、继续用原生上游回答，绝不再把局域网打进黑洞。
- **DNS 接管改为文件驱动**：不再把 `dhcp.@dnsmasq[0].server` / `noresolv` 写进 UCI（旧版本崩溃或恢复配置会留下永久死指针）。停止/回滚只需删除 `/tmp/dnsmasq.d/flclash-dns.conf` 并重启 dnsmasq；升级时自动识别并迁移 1.8.x 的 `dns_saved` 状态。
- **修复 IPv6 wildcard 探测**：`[::]:1053` 的 wildcard 监听以前被 `netstat | grep 127.0.0.1` 判定为「内核未就绪」，IPv6 策略下 DNS 接管被静默跳过；Rust 侧按 `/proc` 的 wildcard/loopback 地址正确识别。
- **关闭内核必清陈旧规则**：`service-core stop` 改为**同步**执行 `deactivate → ubus delete → 等待进程退出 → teardown → purge`，若 procd 的 `term_timeout` 内仍未退出，会对**本插件的** core 进程补发 TERM/KILL 后再清理，不再依赖 2 秒后的 detached sync；`sync` 也不再因为「别的代理插件的 mihomo/sing-box 在跑」而提前返回——本插件自己的 `inet flclash`、fwmark 策略路由、DNS drop-in 总是清理，`inet mihomo` / `inet sing-box` / table 2022 / Meta 设备只在确认没有其它内核运行时处理，绝不误杀。
- **修复 IPv6 DNS/代理接管**：sing-box 的 `dns-in` 以及 redirect/tproxy 入站在 IPv6 接管时改为 `::` 双栈监听（与 HomeProxy 一致）；此前固定 `0.0.0.0` 会让 nft 重定向到 `::1` 的 AAAA 查询与 TCP 无人接收，表现为「开启 IPv6 后部分设备 DNS 卡死 / 网页打不开」。DNS Guard 同样双栈绑定，ACL 模式下被劫持的客户端也改指向 Guard，核心重启期间仍能靠原生上游解析。
- **默认内核 sing-box**：`core_type` 新装默认 `sing-box`，CI 同时预装官方 sing-box 与 mihomo（均为 GitHub Release 静态 musl + digest/size 校验）；没有订阅时生成最小原生 sing-box 文档（mixed/redir/tproxy/dns-in + clash_api + `default_mark: 333`），内核可以直接启动，不再停在「no usable config」。已有安装保持原 `core_type` 不变，可随时在 LuCI/WebUI 切换；uci-defaults 与 Rust 规则引擎的缺省值都已对齐为 sing-box。
- **sing-box DNS 增强**：DNS 服务器 `domain_resolver` 改为 1.12+ 的对象格式；国外解析器先 `evaluate`，返回 SERVFAIL/REFUSED 或解析出 CN 地址时自动回退国内解析器，最后 `respond` 结束（对齐 HomeProxy 的 response fallback）；补 `[::]:1053` 监听与 `route.default_domain_resolver`。同时修复最新 sing-box 1.14 的两个启动阻断：`cache_file.flush_interval` 已是未知字段、响应式 DNS 规则必须前置 `evaluate`，并用官方 `sing-box check` 实测通过。
- **转换/更新也原生**：Clash→sing-box 的 cipher 别名修正与 urltest `idle_timeout` 约束移入 Rust；内核与 Geo/`.srs` 更新改用 reqwest + rustls 下载、进程内 gunzip/tar 解包、sha256 校验与原子替换/回滚，不再依赖 curl/gunzip/tar/find。
- 新增 Rust 单元测试覆盖：DNS drop-in 顺序与死上游过滤、Guard 主备切换 / 双栈监听 / 关闭状态兜底、SERVFAIL 构造、redirect/tproxy/tun 规则渲染、config.yaml 幂等改写、最小 sing-box 文档与 DNS 响应回退（`cargo test --locked` 共 169 项）。

## 版本说明（1.8.9）

`1.8.9` 修复 DNS 接管可能把整个局域网的解析彻底打死的两个缺陷。

- **不再把死掉的 loopback 上游当成「用户原生 DNS」保存。** `dns_save()` 过去把 `dhcp.@dnsmasq[0].server` 原样存进 `saved_server`，于是别的代理插件遗留的 `127.0.0.1#5333` 这类早就没人监听的端口被当成本机原生上游，`dns_off()` 每次停止代理都把它还原回来——即使那个插件早已卸载。现在保存时跳过监听不到的 loopback 上游，而**仍然存活**的本地解析器（AdGuard Home / unbound 等）照常保存与还原。
- **接管前先确认内核真的在提供 DNS。** `dns_on()` 过去直接把 dnsmasq 指向 `127.0.0.1:<dns_port>` 并同时置 `noresolv=1`，不等内核的 DNS 监听器绑定完成。内核尚未就绪时 dnsmasq 一个可用上游都没有，局域网所有查询失败，直到下一轮 converge 才恢复。现在先探测端口，探不到就保留原生上游并返回失败，交给 60 秒的 converge 重试。
- 端口比对改用 `core_dns_port()` 而非内置默认值，sing-box 内核跑在自定义端口时也能认出是自家接管。

新增 `test/dns-handooff.sh`：mock 掉 `uci` 与 `netstat`，覆盖死上游、内核未监听、正常往返、本地解析器保留、幂等五组场景。

## 版本说明（1.8.8）

`1.8.8` 按 HomeProxy 的思路改造 DNS 默认策略：**不再默认 fake-IP，改为 real-IP（`redir-host`）+ 入站 sniffer**。

- 新装默认 `flclash.dns.mode=redir-host`；`enforce_invariants` 以 UCI 的 DNS 模式为准覆盖订阅里的 `enhanced-mode`，并自动写入 TLS SNI / HTTP Host / QUIC 的 sniffer 块（HTTP 带 `override-destination`），所以域名分流规则在只有真实 IP 时仍然生效。
- 分流规则：`proxy-server-nameserver` 优先使用**机场下发**的节点解析 DNS（缺失时回退到国内加密 DNS）；`geosite:cn` / `geosite:private` 走国内加密 DNS，`geosite:geolocation-!cn` 与 fallback 走国外加密 DNS（DoH/DoT），`fallback-filter.geoip=CN`。
- real-IP 的好处：内核重启、下游路由缓存都不会造成 fake-IP 黑洞；代理停止时 DNS 仍返回真实地址，基础连通性不受影响。

## 版本说明（1.8.6）

`1.8.6` 修复 LuCI「客户端设置」页两个按钮点了没反应的问题：LuCI 的 `ui.createHandlerFn()` 在调用处理函数**之前**就会给按钮加 `spinning` 并设置 `disabled=true`，而视图里的 `withBusy()` 用 `btn.disabled` 做防重入判断，因此每次都直接返回——「切换配置」和「应用（预选节点）」从未真正调用后端。现在 `withBusy()` 改用私有 `_flclashBusy` 标记；内核停止时预选、内核运行时实时切换、切换配置都已实测生效。

## 版本说明（1.8.5）

`1.8.5` 修复「应用配置」在干净安装上失败、进而无法预选节点的问题：

- **预装 GeoIP（加速源优先）**：CI 下载 geo 资产时优先走 `gh.acg2.mom` / `ghfast.top` / `gh-proxy.com` 加速源，最后才回直连；并把 `GeoIP.dat` 与 `geoip.metadb`、`GeoSite.dat` 一起打进包，订阅声明 `geodata-mode: true` 时无需运行时下载，`mihomo -t` 与内核启动都能离线完成。若旧安装/手动清理后缺少 `GeoIP.dat`，`enforce_invariants` 会自动降级为 mmdb 模式（GEOIP 用 metadb、GEOSITE 用自带 GeoSite.dat），避免现场下载 17 MB 导致应用失败。
- **文案修正**：节点选择器在「无可用策略组」时不再误报「内核未运行」，改为提示当前配置没有可选策略组。

内核停止时的预选节点链路（`list_proxies` 离线负载 → `select_proxy` 保存 pending → 启动时 `apply_pending_selection` 生效）已实测可用。

## 版本说明（1.8.4）

`1.8.4` 修复 **apk 升级后旧二进制还在跑** 的问题：apk 只执行新包的 `post-upgrade`（不会跑旧包 `prerm`），旧 `flclash-api`/内核进程仍在，procd 认为实例参数未变于是继续复用——`start` 无法替换二进制，升级后版本号仍是旧的。现在升级后直接 `restart` 重新声明所有实例，并清掉 `/etc/config/flclash.apk-new`。

## 版本说明（1.8.3）

`1.8.3` 修复 LuCI 任务型操作一直显示「Working…」、列表不自动刷新的问题：REST API 的 `/tasks/{id}` 返回 `{"task": {...}}`，但前端 `waitTask()` 只读顶层 `state/status`，永远看不到 `done`，于是每个更新/应用/导入按钮都会空等最多 5 分钟，期间 `state.busy` 卡住、10 秒轮询也不再重绘。现在 rpcd 的 `get_task` 返回内层任务对象，前端再做一次防御性解包；任务完成后按钮立即复位、列表自动刷新。

## 版本说明（1.8.2）

`1.8.2` 修复内核偶发 **SIGBUS 崩溃**：`runtime-init.sh` 每次服务启动都会 `: > cache.db`，而 mihomo 用 bbolt 以 mmap 方式持有这个数据库，文件被外部截断后下一次写事务访问映射页就会在 `bbolt.(*DB).meta` 里 SIGBUS。现在只在文件缺失时创建，绝不截断已有数据库；`/var/run` 本身是 tmpfs，重启后天然从空文件开始，reload 也保留已选节点与 fake-IP 缓存。

## 版本说明（1.8.1）

`1.8.1` 修复本地导入的两个解析问题：

- **YAML 1.1 合并键**：Clash 模板常用锚点把公共策略组选项合并进每个组（`<<: *group-common`）。serde_yaml 不实现合并键，校验器因此把这类配置判成「策略组缺少 type」并拒绝导入，而 mihomo（go-yaml）本来能正常读取。现在导入、校验、Clash→sing-box 转换三条路径都会先展开合并键（显式键优先，序列中靠前的来源优先），并按 YAML 规范删掉 `<<`。
- **缩进无关的列表计数**：serde_yaml 输出的 `proxies:` / `proxy-groups:` 序列是顶格 `- item`，旧的按行计数器把它当成新的顶层键，导致 sing-box JSON 导入后列表显示 0 个节点/策略组。计数逻辑已兼容顶格序列。

## 版本说明（1.8.0）

`1.8.0` 修复「升级后控制面消失」的一整条链路：旧 `prerm` 调用 `stop-all.sh` 会顺带清空 `proxy.enabled/mode`（升级即偷偷关代理），`postinst` 又只 `enable` 不 `start`，因此升级后 9098 WebUI 一直连不上，日志里还会留下 `flclash-api binary missing`。现在 `prerm` 只做 `stop` 并清理本插件自己的进程/规则，`postinst` 跑完 uci-defaults 后自动启动整套服务；init 脚本在解包窗口内等待二进制落盘（最多 6s）并带 generation 栅栏延迟重试一次；rpcd 在 API 传输层失败时自动拉起 `flclash-api` 并重放幂等 GET，`api_down` 透传到前端，不再显示误导性的「后端正忙」。

同时修正全新安装的体检语义：`preflight.sh` 不再依赖 core 启用（默认 `main.enabled=0` 时也会生成本机能力报告），`get_health` 新增 `proxy_mode`/`takeover_expected`，代理关闭时 nft 表与 :1053 监听显示中性的 Off，只有开启却缺失才报「不可用」。

## 版本说明（1.7.5）

`1.7.5` 把 peer 发现改成纯 Rust 的 DoH 解析：后端读取机场 `dns.proxy-server-nameserver`，直接向机场的私有 DoH 发 DNS wire 请求，解析 A/AAAA（含 CNAME 链），过滤 fake-ip/内网地址，再按 `server_port` 改写 sing-box outbound。不再启动 mihomo helper、不依赖 `/proc/net/tcp`、不 exec 任何外部进程。DoH 不可用时回退到上次 peer 缓存；缓存也没有则保留原地址并让 sing-box 如实报错。

## 版本说明（1.7.4）

`1.7.4` 把 peer 兜底从 shell 脚本收进 Rust 后端：`coremgmt::switch` 直接调用 `peer::patch_singbox_peers`，由后端读取配置、启动/停止临时 mihomo、触发组延迟、解析 `/proc/net/tcp`、按 `server_port` 改写 outbound，并持久化 peer map。活动内核是 sing-box 且没有运行中的 mihomo 时，后端会自己启动一个 TUN-less 临时实例；没有二进制时读取 `/etc/flclash/singbox-node-peer.map`；两者都没有则保留原地址并如实报错，不写 fake-ip、不伪造延迟。

## 版本说明（1.7.3）

`1.7.3` 补上 sing-box-only 的兜底：切换到 sing-box 且本机没有运行中的 mihomo 时，若官方 mihomo 二进制仍在，插件会启动一个不接管 TUN、独立控制器和端口的临时 mihomo，只用于拨号学习节点真实 peer，学完立即退出；延迟仍由当前 sing-box 的 `/proxies/{name}/delay` 测量。若二进制也不在，则复用 `/etc/flclash/singbox-node-peer.map` 上次成功学习的 peer；没有 peer 就如实保留原地址并返回错误，不写 fake-ip、不伪造延迟。

## 版本说明（1.7.2）

`1.7.2` 让 sing-box 在节点声明 `mptcp: true` 时给 outbound 加上 `tcp_multi_path: true`，与 mihomo 的 MPTCP 路径保持一致；该字段是 sing-box 1.4+ 的 Dial Field，不改变节点协议、凭据或测速链路。对不支持 MPTCP 的节点不添加该字段，避免无谓的多路径开销。

## 版本说明（1.7.1）

`1.7.1` 修复 sing-box 在 MPTCP 节点上的真实兼容问题：部分机场会给节点加 `mptcp: true`，mihomo 能拨通 DNS 之外的 MPTCP peer，而 sing-box 没有 MPTCP outbound，只会反复拨系统 DNS 返回的不可达地址，表现为逐节点 `/delay` 全部 503、日志 `connect: no route to host`。

切换 sing-box 前，插件现在会趁 mihomo 仍在运行触发一次组延迟，从 `/proc/net/tcp` 学习每个节点端口实际拨通的 peer，再按 `server_port` 精确改写 sing-box outbound 的 `server`；路由与转换器两条路径都会执行，学习不到 peer 时保持原配置，不伪造地址或延迟。实测 4 节点批量 3/4 成功（SGP/HKG/TWN），USA 节点当时上游 503；代理出口与 mihomo 一致，切回 mihomo 不受影响。

## 版本说明（1.7.0）

`1.7.0` 引入 **Rust Native Async Probe Engine**：后端新增 `flclash-api/src/probe/`，由 Tokio 统一调度节点批量测速，并为 mihomo 与 sing-box 分别建立适配层。节点测速仍走各自内核的控制器 `/proxies/{name}/delay` 真实代理链路，不把 TCP 直连或 ICMP 结果冒充代理延迟。

同时新增直连网络诊断：DNS（A/AAAA/CNAME/MX/TXT/NS/SRV/PTR，UDP/TCP 回退）、TCP Connect、TLS（Rustls，证书校验开启）、HTTP/HTTPS（DNS/TCP/TLS/TTFB/下载耗时/速度）与 ICMP（IPv4/IPv6 ping socket）。直连结果会明确标注“不经过代理节点”，与代理测速分开显示。

批量测速支持并发上限、队列等待超时、整体取消、实时进度、失败节点隔离与 P50/P90/P95/P99 统计；内核切换/重启会取消旧引擎任务并递增 epoch，晚到的旧结果不会写入新内核视图。配置默认值在 `/etc/config/flclash` 的 `probe` 段，可通过 `concurrency`、`timeout_ms`、`url` 覆盖。

## 版本说明（1.6.48）

`1.6.48` 修复 `1.6.47` 的一个交互细节：`Test all` 之前仍被 LuCI 的 handler 包装自动 `disabled` 并转圈，自动测试期间手动点击仍会等整轮结束。现在改为普通 click handler，测试期间按钮**真正保持可点**，重复点击直接复用当前测试。

### 1.6.47

`1.6.47` 让通断测试不再被日志和状态轮询挤占：11 个站点改为**一次 rpcd 请求**，后端用 `curl --parallel` 同时探测，失败站点不再串行拖慢其它站点；测试运行期间暂停日志、状态、版本和更新轮询，且“Test all”按钮保持可点，不会因为自动测试正在跑而点不动。

### 1.6.46

`1.6.46` 取消 LuCI 日志只显示最新 300 行的限制：1500 行全部挂载、可滚动、可复制、可筛选。渲染改为每 100 行一批、按 `requestAnimationFrame` 逐帧追加，单帧只处理一小段 DOM，因此加载日志时按钮、筛选和滚动仍能响应。每批只创建约 100 行，配合逐帧让出主线程，滚动和按钮不会被一次 1500 行的同步重建卡住。

### 1.6.45

`1.6.45` 优化 LuCI 状态页日志加载：首屏先取最新 300 行立即上屏，再在后台补齐 1500 行历史；rpcd 不再按 3 倍行数过取（仅在关键字过滤时才放大），并去掉日志数组的二次拼接/拆分；日志源为“全部”时后端不再对 2 MiB 环内每一行做小写复制。重复内容不再重建 DOM，滚动与筛选保持流畅。

### 1.6.44

`1.6.44` 修复手动节点切换“返回成功但流量没变”的问题，并重做 IP 归属刷新：规则/直连模式不再允许切到只读的 `GLOBAL`，切换请求写完会回读策略组确认；出口 IP 取样从 10 分钟缩短到 3 分钟，切换节点后自动重查，LuCI 状态页新增「刷新 IP 信息」按钮，WebUI 点击国家/地区徽章即可立即刷新。内核未启动时，LuCI 与 WebUI 会直接读取当前配置的策略组和节点，允许先预选节点并写入 UCI；下次启动内核（含重启、切换配置或开机自启）后自动应用，不再显示“没有可切换的组 / 该组下没有节点”。

## 近期亮点（1.6.42）

> [!NOTE]
> `1.6.42` 在全栈安全加固（PR #2）基础上进一步完成了运行时性能、脚本超时保护与 WebUI 视觉动画打磨：

| 维度 | 改进内容 |
| --- | --- |
| **安全加固** | 限制备份 gzip 流式解压上限防炸弹、禁止 `?secret=` URL 传参、核心报错多凭据脱敏、`webui_token` 收口至 `write` 作用域、消除临时文件竞态与 Shell 路径/注入风险 |
| **性能与稳定性** | `singbox::convert()` 下沉 `spawn_blocking`；外部脚本（`proxy-rules.sh` / `geo-update.sh` / `init` / `dnsmasq`）统一硬超时 + `kill_on_drop`；UCI 读取按 `/etc/config/flclash` `mtime` 批量缓存；收窄 `st.hist` 与 `node_domains` 锁作用域 |
| **WebUI 体验** | 自绘「娜娜莉」二次元猫娘动态 SVG 头像、双层轨道花瓣开关与心电状态图标、实时速率曲线脉冲信标与流动正弦波进度条、可展开/收起侧栏与 4 列仪表盘对齐修复 |
| **LuCI 修复** | 修复 `client.js` 轮询注销 `controller` 未定义报错，补全表单按钮 `type="button"` 与页面切换定时器清理 |

## 快速开始

### 安装

从 [Releases](https://github.com/LianXia233/luci-app-flclash/releases) 下载与设备架构、固件匹配的**单个包**：

| 固件 | 包格式 | 文件示例 |
| --- | --- | --- |
| ImmortalWrt 25.12.2 / SNAPSHOT | `.apk` | `..._aarch64_cortex-a53_immortalwrt-*.apk` |
| OpenWrt 25.12.x | `.apk` | `..._aarch64_cortex-a53_openwrt-25.12.apk` |
| OpenWrt 24.10.x / 23.05.x | `.ipk` | `..._aarch64_cortex-a53_openwrt-24.10.ipk` |

```sh
# apk（OpenWrt 25.x / ImmortalWrt）
apk add --allow-untrusted ./luci-app-flclash_*.apk

# ipk（OpenWrt 23.05 / 24.10）
opkg install ./luci-app-flclash_*.ipk
```

> apk 由构建 SDK 签名，其公钥不在设备默认信任库中，因此首次安装需要 `--allow-untrusted`。

从旧版（`1.5.x` 单包 apk 或更早的三包）升级：直接安装新包即可——`uci-defaults` 会一次性把旧 `core_mode=ipc` 迁移为 `cli`、替换内核二进制并保留订阅 / 混入 / `api.secret`。更早的三包（`flclash-core` / `flclash-api` / `luci-app-flclash-webui`）建议先卸载以避免文件归属冲突。

安装后的服务自启策略：

| procd 实例 | 开机自启 | 说明 |
| --- | --- | --- |
| `flclash` 的 `api` | ✅ | WebUI + Rust 后端（`9098`） |
| `flclash` 的 `core` | 由 `flclash.main.enabled` 决定 | 代理内核；默认不自启，由 LuCI 总开关 / WebUI 控制 |
| `flclash` 的 `converge` | ✅ | 60 秒收敛循环（接管自愈） |

安装后：

1. 打开 LuCI：**服务 → FlClash**，在「服务状态」点「启动内核」或直接「Open WebUI」；
2. 在「订阅与配置」导入订阅并「启用」；
3. 在「客户端设置」选择透明代理模式，保存并应用。

## 架构

```text
浏览器 ──► LuCI（client / profiles / node / advanced / status 五视图）
        └─► rpcd ubus 对象 flclash（luci.flclash，ACL 收口 + 输入校验）
              ├─ UCI 读写（flclash.main/proxy/dns/api/webui/update）
              ├─ /etc/init.d/flclash（统一 procd 服务：core + api + converge）
              └─ curl(带 0600 secret) → 127.0.0.1:9098/flclash/api/*
                                            └─ flclash-api（Rust/Tokio）
                                                  ├─► 127.0.0.1:9097 sing-box clash_api / mihomo CLI 控制器
                                                  ├─► Rust rules engine（nft / policy routing / fw4 include）
                                                  └─► Rust DNS Guard（:1055 → 内核 :1053 / 原生上游兜底）

浏览器 ──► http://<IP>:9098/flclash/        静态 WebUI（可选高级面板，与 LuCI 共享同一后端）
```

| 组件 | 安装路径 | 说明 |
| --- | --- | --- |
| sing-box（默认） | `/usr/bin/sing-box` | **官方 SagerNet/sing-box Release 二进制**，静态 musl，随包预装 |
| mihomo（兼容） | `/usr/bin/mihomo` | **官方 MetaCubeX/mihomo Release 二进制**，静态 musl，随包预装 |
| Rust 后端 | `/usr/bin/flclash-api` | Rust/Tokio；REST + WS + 静态 WebUI + 原生 HTTPS 出站（rustls/webpki-roots） |
| procd 服务 | `/etc/init.d/flclash` | 统一服务：`core` / `api` / `converge` 三实例 |
| 规则/DNS 引擎 | `flclash-api --rules` | REDIRECT / TPROXY / TUN 收敛、ACL、DNS 接管、offload 守护、残留清理（兼容 shim 仍在 `/usr/libexec/flclash/proxy-rules.sh`） |
| DNS Guard | `flclash-api` 内置 | dnsmasq → `:1055` → 内核 `:1053`；失败自动回退原生上游 |
| 环境预检 | `flclash-api --rules preflight` | kmod 探测 / TUN / IPv6 / CA / 时钟 → `/var/run/flclash/preflight.env` |
| 核心控制 | `flclash-api --rules service-core` | 供 `-init` 使用：只重启 core 实例，不打断 WebUI；停止时同步清理 |
| LuCI | `htdocs/luci-static/resources/`（JS）、`root/usr/share/luci/menu.d/`、`root/usr/share/rpcd/{acl.d,ucode}/` | 原生多视图 + ACL + ubus 对象 |
| WebUI | `/www/flclash/` | HTML5（与 LuCI 共存的可选面板） |
| UCI 配置 | `/etc/config/flclash` | 唯一 conffile |

### 端口

| 端口 | 绑定 | 用途 |
| --- | --- | --- |
| `9097` | `127.0.0.1` | mihomo `-ext-ctl` / sing-box `clash_api` 控制器 |
| `7892` | `*`（接管时 `allow-lan` 强制开启） | mixed HTTP/SOCKS 代理入口 |
| `7893` | `*` | 透明代理 TCP REDIRECT 入口 |
| `7894` | `*` | 透明代理 UDP TPROXY 入口 |
| `1053` | `*` | 内核 DNS 监听器（nft 劫持目标） |
| `1055` | `*` | Rust DNS Guard（dnsmasq 的唯一上游；IPv4/IPv6 双栈，失败回退原生 DNS） |
| `9098` | `0.0.0.0` | `/flclash/api` 与 `/flclash/` WebUI |

接管生效时 `allow-lan` 被强制为 `true`（REDIRECT 的目的地址是接口地址而非回环）。作为补偿，`fw4 input` 通过 `config include` 永久挂载 **FlClash WAN Proxy Guard**：非 LAN 接口访问 `7892/7893/7894/1053/1055/9098` 直接 reject，避免在 WAN 侧变成开放代理或开放 DNS 解析器。

`9098` 默认对 LAN 开放，但首次安装会自动生成 API secret（0600 文件，绝不写入 UCI）。LuCI 的「Open WebUI」通过 rpcd 颁发短时跳转令牌（tmpfs 0600 文件、上限 64 条、重启即失效），长期密钥不出现在 URL/ubus/ACL 会话中。

## 透明代理状态机

所有接管状态由 **Rust 规则引擎**（`flclash-api --rules sync`）**统一收敛**：

```text
            ┌─ 内核未运行 ──► 全部拆除（REDIRECT 表 / DNS 接管 / 策略路由 / TUN 残留工件）
sync() ─────┼─ config.tun.enable=true 且 TUN 设备在线 ──► TUN 模式（内核自管，撤下 REDIRECT 表）
            ├─ 其余 + UCI wish=1 ──► REDIRECT/TPROXY 模式（LAN 劫持表 + dnsmasq→DNS Guard + 本机 OUTPUT）
            └─ 其余 ──► 全部拆除
```

| 要点 | 说明 |
| --- | --- |
| **统一 procd** | 一个 `init.d/flclash` 三个实例；`reload` 只重启变更的实例（procd 实例哈希比对），改 DNS/端口不会打断 WebUI 的 WebSocket；`service-core` 通过 `ubus service delete instance=core` 实现 core 单独重启 |
| **TUN 模式** | sing-box 原生 TUN（`auto_route` / `auto_redirect`）或 mihomo sing-tun（默认设备 **Meta**）；进入 TUN 失败 15s 后自动回退 REDIRECT |
| **本机接管** | nft `output` 链把本机非私网 TCP REDIRECT 到 `7893`；内核 socket mark（`routing-mark: 333` / `route.default_mark: 333`）豁免自身出站防环路 |
| **kmod 探测** | 启动前动态 `modprobe nft_nat / nft_tproxy / tun`（内置模块走 sysfs 识别）；缺失时写 `preflight.env`，规则引擎把不可用的模式自动降级（tproxy→redirect→off）并输出中文日志 |
| **IPv6 容错** | 内核 `disable_ipv6=1` 时：预检记录、sing-box 转换器强制 IPv4-only（读 `/proc` 降级）、DNS 劫持不发 v6 规则、`ipv6=off` 策略过滤 AAAA |
| **硬件卸载** | `flow_offloading(_hw)` / `bridger` 接管期间禁用并快照，停止时按原值精准还原（用户中途手动改过则尊重用户） |
| **DNS 接管** | nft 直劫持 `:53 → 1055` + dnsmasq → DNS Guard 双通道（Guard 双栈监听，内核失败即回退原生上游）；ACL 非 all 模式不动 dnsmasq（避免未列名单客户端 DNS 泄漏），但被劫持客户端同样走 Guard，核心重启期间 DNS 不中断 |
| **残留清理** | 任何停止路径都会同步拆除：UCI wish 清零 → Rust 引擎删除 `inet flclash`、fwmark/策略路由、DNS drop-in、TUN 残留 → 孤儿进程按 argv 归属清扫（不误杀其他代理插件的内核） |

状态落在三处：UCI `flclash.proxy.mode`（用户期望）、`/tmp/flclash-proxy.state`（`on` / `tun` / `off`，收敛结果）、nft 规则本身。

## 配置项

`/etc/config/flclash` 分为 `main`、`proxy`、`dns`、`api`、`webui`、`update` 段。`uci-defaults` 只补齐缺失键，不覆盖已有配置。

<details>
<summary><b>完整 UCI 配置</b></summary>

| 段 | 选项 | 默认 | 说明 |
| --- | --- | --- | --- |
| `main` | `enabled` | `0` | 代理内核总开关（开机不自启，WebUI/LuCI 控制） |
| `main` | `core_type` | `sing-box` | `sing-box`（默认，官方 SagerNet）/ `mihomo`（兼容） |
| `main` | `core_mode` | `cli` | 1.6 起恒为 `cli`（旧 `ipc` 由 uci-defaults 迁移） |
| `main` | `config_file` | `/etc/flclash/config.yaml` | mihomo 配置路径 |
| `main` | `external_controller` | `127.0.0.1:9097` | 控制器监听地址 |
| `main` | `mixed_port` | `7892` | mixed 代理端口 |
| `main` | `mode` | `rule` | `rule` / `global` / `direct` |
| `main` | `log_level` | `warning` | `silent`~`debug` |
| `main` | `tun_stack` | `mixed` | TUN 协议栈（写进 config.yaml 的 tun 块） |
| `main` | `mem_limit` / `gc_percent` | 自动 | GOMEMLIMIT / GOGC 覆盖（空 = 按 RAM 自动：≤160MB→64MiB/GC40，≤320MB→128MiB/GC50，≤640MB→256MiB/GC75，其余 60% RAM） |
| `proxy` | `mode` | `off` | `off` / `redirect` / `tproxy` / `tun`（单一真源） |
| `proxy` | `ipv6` | `proxy` | `proxy`（双栈）/ `off`（过滤 AAAA）/ `direct` |
| `proxy` | `quic` | `proxy` | `proxy` / `reject`（逼回落 TCP）/ `bypass` |
| `proxy` | `acl_mode` | `all` | `all` / `allow`（白名单）/ `block`（黑名单） |
| `proxy` | `acl_ip` / `acl_ip6` / `acl_mac` | 空 | 客户端名单（单类上限 256） |
| `proxy` | `bypass_cidr` / `bypass_cidr6` / `bypass_port` | 空 | 目标网段 / 端口绕过 |
| `proxy` | `local_takeover` | `1` | 路由器自身出站接管 |
| `proxy` | `auto_disable_offload` | `1` | 接管期间禁用硬件卸载 |
| `proxy` | `dns_port` / `redir_port` / `tproxy_port` / `routing_mark` | 1053/7893/7894/333 | 运行时端口与 fwmark |
| `dns` | `split` | `1` | 分流总开关（0 = 完全保留订阅/自定义 dns: 块） |
| `dns` | `mode` | `redir-host` | `fake-ip` / `redir-host` / `mixed` |
| `dns` | `guard_port` / `guard_listen` | `1055` / 空 | Rust DNS Guard 监听；空 = `0.0.0.0:<guard_port>` |
| `dns` | `domestic_dns` / `foreign_dns` / `bootstrap_dns` | 阿里/腾讯/Cloudflare | 分流解析列表（enforce_invariants 的真源） |
| `dns` | `direct_dns` / `proxy_dns` | 空 | 直连 / 节点域名专用解析 |
| `api` | `listen` | `0.0.0.0:9098` | API/WebUI 监听 |
| `api` | `secret_file` | `/etc/flclash/api.secret` | 0600 密钥文件（绝不入 UCI） |
| `api` | `require_secret` | `1` | 空/短密钥 = 硬启动失败 |
| `webui` | `webui_path` / `webui_port` | `/flclash/` / `9098` | 静态 WebUI |
| `webui` | `wan_access` | `0` | 0 = 仅 LAN/loopback 可访问面板与 API；1 = 允许 WAN。fw4 input guard 随 UCI apply 重建 |
| `update` | `channel` / `mirror` | `stable` / 空 | 在线更新通道与镜像前缀 |
| `update` | `geo_mirror` | 空 | Geo 规则集镜像前缀（空 = 内置加速镜像链） |

</details>

## rpcd 对象

LuCI 五视图全部通过 ubus 对象 `flclash`（`root/usr/share/rpcd/ucode/luci.flclash`）调用，受 `luci-app-flclash` ACL 约束，所有参数先校验（id / 端口 / CIDR / MAC / 枚举 / URL scheme）再使用。密钥以 `curl -K` 配置文件方式传递，命令行不落 secret。

| 类别 | 方法 |
| --- | --- |
| 读 | `get_status` `get_health` `get_runtime` `get_versions` `get_logs` `get_connectivity` `get_outbound` `get_config` `get_system_proxy` `list_profiles` `get_profile_raw` `list_proxies` `list_rules` `list_rule_providers` `get_dns_config` `query_dns` `list_dns_queries` `list_snapshots` `get_mixin` `get_task` `get_update_status` `get_secret_meta` |
| 写 | `set_service` `set_secret` `save_client` `save_dns` `apply` `switch_core` `update_core` `update_geo` `import_profile` `import_local_profile` `update_profile` `update_all_profiles` `apply_profile` `patch_profile` `delete_profile` `save_profile_raw` `select_proxy` `test_proxy` `test_group` `update_rule_provider` `update_proxy_provider` `save_acl` `save_mixin` `validate_config` `flush_dns` `close_connection` `create_snapshot` `restore_snapshot` `delete_snapshot` `upload_snapshot` `clean_logs` `webui_token` |

`webui_token` 属于**写**作用域：它铸造的跳转令牌等价于 WebUI 主密钥的全部能力（改配置、切内核、导入订阅、恢复快照、改防火墙规则），只读用户不应获得。`get_secret_meta` 只回报「是否已配置」与长度，不返回密钥片段。

长操作（导入 / 更新 / 应用 / 恢复 / 内核更新）返回 `{taskId}`，由 LuCI 轮询 `get_task` 等待 `done/failed`。

## API 总览（flclash-api REST，`/flclash/api` 前缀）

鉴权：`X-FlClash-Secret` 头或 `Authorization: Bearer`；WS 走带内 `auth` 帧；LuCI 经 rpcd 代理访问，浏览器不接触 secret。长期密钥**只接受请求头**，不接受 `?secret=` 查询参数（URL 会进入浏览器历史与访问日志）；WebSocket 额外接受 `?token=<短时跳转令牌>`。免鉴权的只有 `GET /version` 与 WebUI 的静态资源（登录页必须先能加载）。

| 方法与路径 | 说明 |
| --- | --- |
| `GET /status` `GET /memory` `GET /version` | 状态快照（2s 缓存）/ 内存 / 版本 |
| `GET /core`、`POST /core/switch`、`POST /core/update`、`GET /core/update/status` | 内核管理与在线更新（mihomo / sing-box） |
| `POST /service/{action}` | 经 `service-core` 只控制 core 实例 |
| `GET /proxy`、`PUT /proxy/mode`、`POST /proxy/{action}` | 透明代理状态与启停 |
| `GET/PUT /proxy/acl` | LAN ACL（保存后 `reapply`） |
| `GET /profiles`、`POST /profiles/import{,-local}`、`/{id}/{update,apply}`、`PATCH /{id}`、`GET/PUT /{id}/raw`、`DELETE /{id}` | 订阅管理（长操作返回 taskId） |
| `GET/POST /proxies/*` `GET/DELETE /connections*` `GET /logs` `GET /logs/raw` `POST /logs/clear` `GET /tasks*` | 代理 / 连接 / 日志 / 任务 |
| `GET/PUT /mixin`、`POST /config/validate`、`GET/PUT /config`、`GET /dns/config`、`GET /dns/queries`、`GET /dns/resolve`、`POST /dns/flush` | 配置与 DNS |
| `GET /providers/{rules,proxies}`、`POST /providers/.../update` | 规则 / 代理提供者 |
| `GET/POST /backup`、`/backup/{restore,upload,download/{name}}`、`DELETE /backup/{name}`、`GET /diagnostics`、`POST /system/geo` | 备份 / 诊断 / Geo |

`GET /logs` 返回控制器内存历史（最多 3000 条）；`GET /logs/raw?lines=&source=&keyword=` 返回 2 MiB 环尾（`{lines, bytes, limit}`，单次最多 8000 行）；`POST /logs/clear` 清空环并写入空文件标记，旧 `core.log/singbox.log/api.log` 由 rpcd `clean_logs` 一并删除。日志窗口放宽到足以容纳完整的 Go goroutine dump，避免 panic 头部被淘汰后无法定位崩溃原因。

## 构建与 CI

### 内核（官方二进制，不再自行编译）

```bash
./scripts/build-core.sh [output-dir]        # 下载 sing-box + mihomo latest（digest 校验）→ root/usr/bin/{sing-box,mihomo}
./scripts/build-core.sh --build [src] [out] # 可选：从源码编译 mihomo（GOAMD64=v1 / GOARM64=v8.0 / GOARM=7 / GOMIPS=softfloat、-trimpath、with_gvisor）
./scripts/verify-core.sh [dir]              # 静态性 / 无 INTERP / 无 NEEDED / 架构校验
```

### Rust 后端与原生引擎（官方 Rust SDK）

```bash
cd flclash-api && cargo test --locked       # 169 项单元/集成测试（含 rules / dnsguard / singbox DNS 兜底）
cargo build --release --locked --target aarch64-unknown-linux-musl --bins
```

`ring` 需要 per-target C 交叉编译器（aarch64 → `gcc-aarch64-linux-gnu`，x86_64 → `musl-tools`），推荐 WSL 内编译。

### CI（`.github/workflows/build-apk.yml`）

```text
binaries (2 arch) ──► package (10 combos) ──► release (10 assets)
```

- **binaries**：rustup 官方 SDK 编译 `flclash-api`（`cargo test --locked` + ELF/静态/架构闸门）；sing-box 与 mihomo 直接取各自官方 Release 资产并用 GitHub API 的 asset `digest` 校验（mihomo `amd64-compatible` = GOAMD64=v1），两者都随包预装。
- **package**（10 组并行）：

| 格式 | 发行版 | 架构 |
| --- | --- | --- |
| apk | ImmortalWrt 25.12.2 / snapshot | aarch64_cortex-a53, x86_64 |
| apk | OpenWrt 25.12.x | aarch64_cortex-a53, x86_64 |
| ipk | OpenWrt 24.10.x / 23.05.x | aarch64_cortex-a53, x86_64 |

  同一份 `luci.mk` 定义适配两种包管理器；SDK 下载走 FluxDown 16 分段 + sha256sums 校验 + `actions/cache`；feeds 只 `update luci`（提供 `luci.mk` 与 `po2lmo` 源码，后者缺失时自举编译，失败则回退英文界面）。
- **release**：断言恰好 6 apk + 4 ipk，生成 `sha256sums.txt`，发布；发布后执行 `Keep only the current release`，删除除当前 `v${PKG_VERSION}` 外的所有 Release 与 git tag，仓库只保留最新版本。

版本号唯一来源：`luci-app-flclash/Makefile` 的 `PKG_VERSION`，CI 断言与 `flclash-api/Cargo.toml`、`flclash/compat.js` 的 UI 版本戳一致（当前 `1.9.4`）。

### 密钥扫描（gitleaks）

仓库里不放任何个人设备信息：订阅链接与 token、控制器 `secret`、路由登录口令、真实出口 IP 都不入库，文档截图里的地址也换成占位值（如 `203.0.113.1`、`192.168.1.0/24`）。

- **规则**：`.gitleaks.toml` —— 默认规则全开，另加 `clash-subscribe-token`、`flclash-controller-secret`、`router-ssh-credential` 三条；测试夹具与文档截图走 allowlist，不关规则。
- **CI**：`.github/workflows/gitleaks.yml` —— push `main`、PR、每周一和手动触发都会扫**整段历史**（`--log-opts=--all`），命中即失败，SARIF 报告作为附件保留 7 天。
- **本地**：

```bash
gitleaks git --config .gitleaks.toml --redact -v --log-opts=--all   # 扫提交历史
gitleaks detect --no-git --config .gitleaks.toml --redact -v        # 扫工作区
git config core.hooksPath .githooks                                  # 启用提交前拦截
```

### 下载源与镜像（默认已开）

内核、规则集和 CI 打包都不再依赖 GitHub 直连，默认顺序是「内置加速镜像 → 直连」，失败自动换下一个，不需要手动配置：

| 资源 | 默认顺序 | 说明 |
| --- | --- | --- |
| mihomo / sing-box 版本号 | ghfast.top → gh-proxy.com → ghproxy.net → GitHub | 读 `releases/latest` 的 302 `Location`，不再访问被墙的 `api.github.com` |
| mihomo / sing-box 资产 | 同上 | 同一个资产 URL 依次加前缀重试，失败先删半截文件 |
| Geo 规则集 `.srs` | fastly.jsdelivr.net → gcore.jsdelivr.net → ghfast/gh-proxy(raw) → cdn.jsdelivr.net | 设备实测 2 秒下完 CN 对，`sing-box rule-set match` 校验后才替换 |
| 自建镜像 | `uci set flclash.update.mirror=https://.../` | 前缀拼在完整 URL 前，优先级最高；Geo 另有 `flclash.update.geo_mirror` |

`build-apk.yml` 里 `sing-box` 与 `mihomo` 都由 CI 下载并**随包预装**（`root/usr/bin/{sing-box,mihomo}`，release 的 `digest` 校验；直连失败会自动换 ghfast / gh-proxy 重试），设备端不需要联网拉内核。设备端的 `flclash-api --core-update` / `--geo-update` 也用同一套镜像链，但改为 Rust + rustls 原生下载。

## 兼容性与限制

- **固件**：OpenWrt **23.05.x / 24.10.x**（`.ipk`）、**25.12.x / SNAPSHOT**（`.apk`）、ImmortalWrt **25.12.2 / SNAPSHOT**（`.apk`）。
- **架构**：`aarch64_cortex-a53` 与 `x86_64`（官方内核资产：GOARM64=v8.0 / GOAMD64=v1，老旧 Atom 无 AVX2 不会 `Illegal instruction`）。
- **静态二进制**：`sing-box`、`mihomo`（官方）与 `flclash-api`（rustup musl）均无 `INTERP`、无 NEEDED；`flclash-api` 内置 rustls + webpki-roots，HTTPS 出站不依赖系统 CA；`flclash-core-bridge` 自 1.6 起不再随包发布（官方 CLI 内核无需 IPC 宿主）。
- **内核依赖**：`kmod-nft-nat` / `kmod-nft-tproxy` / `kmod-tun` 刻意不写为硬依赖（内核 ABI 哈希差异会导致 snapshot 安装失败），改为启动前动态 `modprobe` + 能力降级。
- **Flash 保护**：Fake-IP 缓存 `cache.db` 符号链接到 `/var/run/flclash`（tmpfs），sing-box 缓存固定 `/tmp`；`/etc/flclash` 只有配置 / 订阅 / 密钥（0600/0700）。
- **内存控制**：按 `/proc/meminfo` 自动注入 `GOMEMLIMIT`/`GOGC`，LuCI 高级页可覆盖。
- **升级**：`conffiles` + `keep.d` 保留 `/etc/config/flclash`、订阅、混入与 `api.secret`；旧 `core_mode=ipc` 一次性迁移 `cli`；卸载（prerm）停栈清规则但保留用户数据。

## 验证

仓库内可复现的检查（1.6.42 实测）：

| 检查 | 方式 | 结果 |
| --- | --- | --- |
| Rust 单元测试 | `cd flclash-api && cargo test --locked`（Linux/WSL） | **169 通过 / 0 失败** |
| LuCI JS 语法 | `node --check` 六个视图 | 全部通过 |
| POSIX/ash 语法 | busybox ash `sh -n`（实机 ImmortalWrt SNAPSHOT） | init / uci-defaults / hotplug / 兼容 shim 全部通过 |
| ucode 编译 | 实机 `ucode` 编译 `luci.flclash` | 通过（含运行期 const 修复） |
| CI workflow | YAML 解析 | 5 jobs / 10 组矩阵 |
| 二进制闸门 | CI binaries/package | ELF / 静态 / 无 `INTERP` / 架构匹配 / sing-box+mihomo+flclash-api 三进程文件 |

### 实机验证步骤（ImmortalWrt SNAPSHOT · mediatek/filogic · 内核 6.18.60 · aarch64_cortex-a53 实测环境）

```sh
# 0) 安装与依赖自检
apk add --allow-untrusted ./luci-app-flclash_*.apk
/usr/bin/flclash-api --rules preflight && cat /var/run/flclash/preflight.env

# 1) 服务三实例就位（core 是否运行取决于 flclash.main.enabled）
ubus call service list '{"name":"flclash"}' | jsonfilter -e '@.flclash.instances'

# 2) 启动内核并确认默认 sing-box 生效
uci get flclash.main.core_type                                  # sing-box
uci set flclash.main.enabled='1'; uci commit flclash
/etc/init.d/flclash reload
netstat -lntup | grep -E ':9097|:9098|:1053|:1055'             # 控制器 / API / 内核 DNS / DNS Guard
ubus call flclash get_status | jsonfilter -e '@.core_version'

# 3) 透明代理三态（redirect / tproxy / tun 各验证一轮）
uci set flclash.proxy.mode='redirect'; /etc/init.d/flclash reload
nft list table inet flclash | grep -E 'iifname|redirect to'   # br-lan 53→1053、TCP→7893
cat /tmp/flclash-proxy.state                                   # on
dig @192.168.1.1 example.com +short                           # 经 DNS Guard 正常解析
uci set flclash.proxy.mode='tproxy'; /etc/init.d/flclash reload
nft list table inet flclash | grep -E 'tproxy'                 # UDP TPROXY 7894 + mark 0x162
uci set flclash.proxy.mode='tun'; /etc/init.d/flclash reload
ip link show | grep -E 'Meta|sing-box|singtun'                 # sing-box/mihomo 各自的 TUN 设备
cat /tmp/flclash-proxy.state                                   # tun（失败会自动回退 on 并输出日志）

# 4) 内核停止后的 DNS 兜底与残留清理
/etc/init.d/flclash stop
dig @192.168.1.1 example.com +short                           # 内核停止后仍由原生上游解析
nft list tables | grep flclash || echo OK                     # 无 flclash 表
ip rule | grep -c 2022                                        # 0

# 5) IPv6 三种策略（proxy / off / direct）与内核禁用 IPv6 场景
sysctl -w net.ipv6.conf.all.disable_ipv6=1   # 重启内核后 get_status.health.ipv6_disabled=true，转换器自动 IPv4-only

# 6) ACL 与绕过（allow 白名单 / block 黑名单 / bypass_cidr）
uci set flclash.proxy.acl_mode='allow'; uci add_list flclash.proxy.acl_ip='192.168.1.0/24'; uci commit flclash   # 改成你的 LAN 网段
/usr/bin/flclash-api --rules reapply && nft list table inet flclash | grep -c 'ip saddr'

# 7) 硬件卸载还原
uci get firewall.@defaults[0].flow_offloading          # 接管前值（如 1）
# 接管期间变为 0，停止后按 saved_offload 精准还原；bridger 同理

# 8) 低内存档位（LuCI 高级页或 UCI）
uci set flclash.main.mem_limit='128MiB'; uci set flclash.main.gc_percent='50'; uci commit flclash
/etc/init.d/flclash reload && cat /proc/$(pgrep sing-box)/limits | grep Max   # GOMEMLIMIT 只对 Go 内核生效

# 9) sing-box/mihomo 切换与回滚（check 失败不改 UCI）
ubus call flclash switch_core '{"core":"mihomo"}'
ubus call flclash switch_core '{"core":"sing-box"}'

# 10) 异常停止零残留
/usr/bin/flclash-api --rules stop-all
nft list tables | grep -E 'flclash|mihomo' || echo OK   # 无表
ip rule | grep -c 2022                                   # 0
ip link show Meta 2>&1 | grep -q 'does not exist' && echo OK

# 11) sysupgrade 保留
cat /lib/upgrade/keep.d/luci-app-flclash                 # config + profiles + api.secret
```

管理面（SSH / LuCI）走私网地址不在劫持范围内，应始终可用；接管期间公网来源的回包由 `ct direction reply` / `ct original daddr private` 豁免。

## 目录结构

```text
.
├── .github/workflows/build-apk.yml   # binaries → package(10) → release
├── flclash-api/                      # Rust crate（REST/WS 桥 + 原生规则/DNS 引擎 + 更新器）
├── luci-app-flclash/                 # 唯一 BuildPackage（luci.mk，ipk/apk 双格式）
│   ├── Makefile
│   ├── htdocs/luci-static/resources/ # flclash.js 公共模块 + view/flclash/{client,profiles,node,advanced,status}.js
│   ├── po/{templates,zh_Hans}/       # 284 条 i18n（zh_Hans 全译）
│   └── root/                         # etc(config/init.d/uci-defaults/capabilities/hotplug) + usr(libexec shim/luci/rpcd/ucode) + lib/upgrade + www/flclash（HTML5 面板）
└── scripts/                          # build-core.sh（sing-box + mihomo 官方内核获取）+ verify-core.sh
```

## 许可证与致谢

- 本项目：**GPL-3.0-only**，见 [LICENSE](LICENSE)。
- 默认内核：[SagerNet/sing-box](https://github.com/SagerNet/sing-box)（官方 Release 二进制）。
- 兼容内核：[MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)（官方 Release 二进制）。
- LuCI 架构参照：[luci-app-homeproxy](https://github.com/ImmortalWrt/homeproxy)（DNS 兜底/回退策略亦对照其 evaluate + response fallback）。
- WebUI 参考：[Vialibrex/FlClash](https://github.com/Vialibrex/FlClash)。

> 本项目不收集订阅或设备凭据。出口 IP 归属展示会向 `www.cloudflare.com` 等公共 IP 服务发起查询（暴露当前出口 IP）；其余数据仅保存在设备本地。
