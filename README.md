<div align="center">

# FlClash for OpenWrt / ImmortalWrt

**单包 APK/IPK · 仅 sing-box（跟随 feed 版本） · Rust 原生规则/DNS 引擎 · 原生 LuCI 多视图 + HTML5 WebUI**

<a href="https://github.com/LianXia233/luci-app-flclash/releases"><img alt="version" height="20" src="https://img.shields.io/badge/version-2.2.1-0f766e?style=flat-square"></a>
<a href="LICENSE"><img alt="license" height="20" src="https://img.shields.io/badge/license-GPL--3.0--only-0f766e?style=flat-square"></a>
<a href="#兼容性与限制"><img alt="arch" height="20" src="https://img.shields.io/badge/arch-aarch64__cortex--a53%20%7C%20x86__64-0891b2?style=flat-square"></a>
<a href="https://github.com/LianXia233/luci-app-flclash/actions/workflows/build-apk.yml"><img alt="CI" height="20" src="https://img.shields.io/github/actions/workflow/status/LianXia233/luci-app-flclash/build-apk.yml?style=flat-square&label=CI"></a>

[功能](#功能) · [2.2 变更](#22-变更原生-dns-引擎) · [2.1 变更](#21-变更sing-box-深度优化) · [2.0 变更](#20-变更) · [快速开始](#快速开始) · [架构](#架构) · [防火墙规则](#防火墙规则) · [配置](#配置项) · [API](#api-总览) · [兼容性](#兼容性与限制)

</div>

---

FlClash 的 OpenWrt 移植：把 **[SagerNet/sing-box](https://github.com/SagerNet/sing-box) 内核**、**Rust/Tokio API 与原生规则/DNS 引擎**、**原生 LuCI 多视图**与 **HTML5 WebUI** 装进**一个包**（OpenWrt 25.x / ImmortalWrt 为 `.apk`，23.05 / 24.10 为 `.ipk`）。

**2.0 起只支持 sing-box**，且内核不再随包附带：`sing-box` 是 feed 里的软件包（`+sing-box`，`>= 1.15.0-alpha13`），由固件的包管理器安装与升级。插件只负责生成配置、接管数据面、提供界面。

订阅只需导入一次。后端把订阅归一为 Clash `config.yaml`（仅作中间格式），再结构化转换为 sing-box 原生 JSON（节点、组、规则、DNS、TUN、LAN DNS 入站）。生成结果在应用与启动前都过 `sing-box check`，被拒绝的配置不会覆盖正在工作的内核。

## 2.2 变更（原生 DNS 引擎）

2.2 把插件内所有 DNS 处理收敛到 `flclash-api` 里的一个新模块 `dnsengine`（Rust/Tokio）：没有独立的 DNS Guard 代码，不引入任何外部 DNS 程序，shell/ucode 只负责启动与转发。AtomDNS 的分流、上游、缓存、规则订阅与审计能力都在这个模块里重新实现。

- **单一前端**：dnsmasq 仍指向 `:1055`，由引擎应答；UDP/TCP 双栈监听，只服务 LAN/回环来源。
- **分流**：直接解析 sing-box `.srs`，加载 `geosite-cn.srs` 与 `geoip-cn.srs`；`compat` 模式先问国内，答案无地址或全部为非 CN 地址时改走国外，`safe` 模式列表外直接走国外；学习结果按 TTL 记忆。
- **上游**：`udp://` / `tcp://` / `tls://` / `https://`（保留 DoH 路径），主机名经 bootstrap 解析后固定地址，避免 dnsmasq 回环；同组并发赛跑，按批次故障转移。`foreign_via=core` 时优先走 sing-box DNS（保留代理分流，Fake-IP 已禁用），核心故障后自动回退到 `foreign_dns`。
- **缓存**：TTL 缓存 + 过期先答后刷新（optimistic），容量与懒缓存时长可调；核心 DNS 掉线时自动清空，避免旧应答残留。
- **规则**：Clash 文本/YAML、v2ray `domain:/full:/keyword:/regexp:`、hosts、AdGuard `||…^`、sing-box SRS 在线订阅；四类源（国内/国外/屏蔽/广告）+ 自定义 `/etc/flclash/dns-rules.conf`。内置 Loyalsoldier Surge 规则的两套预设（默认「国内+国外」、「再加屏蔽」），留空类别自动填充；支持手动“更新规则”与按小时自动更新。
- **观测**：查询审计环（客户端、命中规则、实际上游、延迟、应答、缓存/旧缓存）、上游成功率与平均延迟、缓存命中率、规则计数；LuCI「DNS 引擎」页与 HTML5 WebUI 同名页面都可查看、清缓存、重载、更新规则、手动解析。
- **ECS / IPv4 优先 / AAAA·类型屏蔽 / 广告屏蔽** 均在 UCI、LuCI、WebUI 可调，约 2 秒热生效，无需重启服务。默认使用 Redir-Host（不使用 Fake-IP）。
- **代理开关自动收敛**：代理开启时 dnsmasq 只指向引擎，客户端 DNS 全部由引擎处理，代理域名再交给核心 `:1053`；关闭代理时 drop-in、nft 表与策略路由自动移除，dnsmasq 回到原生上游，LAN 解析不中断。
- **UDP/TCP 53 统一劫持**：LAN 的 UDP/53 与 TCP/53（含 IPv6 与 ACL 名单）都重定向到引擎，硬编码解析器的 TCP DNS 不再绕过缓存/规则/审计。
- **防火墙引用不再断链**：fw4 include 指向持久文件 `/etc/flclash/fw4-input.nft` 并纳入 `keep.d`；服务停止时只清空不删除，卸载时同步移除 `firewall.flclash` include，避免刷机/重启后“配置引用在、文件已消失”。
- **界面合并**：原「DNS 进阶」页已删除，内核 DNS 块由「DNS 引擎」页的 UCI 设置统一生成（引擎自动写回 config.yaml 并按需重载内核），不再有第二处 DNS 配置入口。
- **直连 DNS 上游不再被本机重定向回环**：国内 DoH/DoT（`doh.pub`、`dot.pub`、`223.5.5.5`）此前没有 `detour`，出站连接不带 `route.default_mark`，被路由器 OUTPUT 链的 `redirect to :7893` 捕获并绕回内核，表现为持续 `connection refused` / `i/o timeout`。现在所有直连上游（bootstrap / nameserver / direct-nameserver / provider resolver / nameserver-policy）统一 `detour: "DIRECT"`，携带核心 mark 被 OUTPUT 放行；走代理的国外上游保持原有 detour 不变。国内加密 DNS 可继续正常使用，无需改成明文 UDP 53。
- **2.2.1 细节完善**：新增 `main.interrupt_connections`（默认 `1`，切换节点/分组时是否中断已有连接）；DNS 引擎 `cache_epoch` 纳入 `mixed_port`、保留 ECS 查询的 DNSSEC `DO` 位并同步 `dns-guard` 回退列表；前端资源改用 `ui-stamp` 基于内容哈希自动生成缓存戳，不再依赖手动 bump 版本号。

## 2.1 变更（sing-box 深度优化）

2.1 不改架构，只把发给内核的那份 JSON 按 1.15 的真实语义重写了一遍。全部变化都有 `sing-box check`（真机二进制 1.15.0-alpha13）在 CI 里把关。

- **TUN 改用 1.15 内置协议栈**：不再输出 `stack`。1.15 起 sing-box 自带的新栈在吞吐、功耗和内存上都优于 gvisor/system，而 `stack` 已被标记弃用、1.17 删除；订阅里残留的 `stack: gvisor` 会被忽略，保存配置时还会从 YAML 里剔除，避免每次启动打印弃用告警。UCI/WebUI 的「TUN 协议栈」选择器一并移除（留着就是个假开关）。
- **`IP-CIDR` / `GEOIP` 真的会命中**：sing-box 1.12+ 只有遇到 `resolve` 动作才会把域名解析成地址，之前这类规则对 TPROXY/TUN 下的域名流量等于死规则。现在会在第一条地址型规则前插入一条 `{"action":"resolve"}`（全局只用一条）。fake-ip 模式下跳过：那里解析出来还是合成地址，只会白花一次 DNS 查询。
- **fake-ip 下 `GEOIP,CN,DIRECT` 不再失效**：fake-ip 的目标地址永远是 `198.18.0.0/15`，IP 规则集永不命中，等于把大陆流量全推给代理。现在改为落到 `geosite-cn`（域名空间里 fake-ip 才保得住的那份信息），没有 `.srs` 时保持原样丢弃。
- **规则合并与去重**：相邻、同策略、同匹配类型的域名规则会折叠成一条长数组（300 条 `DOMAIN-SUFFIX` → 1 条），随后再做整条去重。线路订阅常见上万条规则，这一步直接决定内核启动解析和每包匹配的开销。DNS 规则同样处理（`nameserver-policy`、`fake-ip-filter`、内置 CN 规则经常指向同一台服务器）。
- **上游去重**：`default-nameserver` 与 `nameserver` 常写同一个 IP，以前会建两个 socket、两套缓存；现在按 协议|主机|端口|路径|detour 折叠成一台，并把 tag 归到 `dns-domestic-*` 这种可读名字上。
- **DoH 路径不再被吃掉**：`https://host/custom/path` 以前只保留 `host`，Path 退回默认 `/dns-query`，AdGuard/NextDNS 这类带账号路径的解析器直接失效；现在 `path` 会原样带进 `servers[]`。
- **DNS 规则显式化**：所有 DNS 规则补上 `action: "route"`，与路由规则同一套写法，1.16 之后不会因为隐式默认被改掉而翻车。
- **每次重启不再重新解析全网**：`cache_file` 增加 `store_dns`（1.14+），DNS 缓存随 fake-ip 映射一起落盘，切配置/改 UCI 触发的重启不再从零冷启动。
- **`tfo` / `smux` 映射**：订阅里的 `tfo: true` → `tcp_fast_open`，`smux.enabled` → `multiplex`（protocol / max_streams / padding 一一对应）。只在订阅显式开启时才写，避免把不支持 mux 的节点打挂。
- **TUN UDP 保活**：`udp_timeout: 10m`（默认 5m 太短，游戏和 QUIC 的 NAT 表项会被提前清掉）。
- **每个 bootstrap 显式 `strategy`**：DoH 主机名在纯 IPv4 线路上解析出 AAAA 会让整台上游不可达，现在所有 `domain_resolver` 都带上了与全局一致的策略。
- **CI 增加真机校验**：`rust-tests` 会下载与依赖同版本的 sing-box，把四种形态（fake-ip、fake-ip + 规则集、redir-host 回退链、TUN）的转换结果交给 `sing-box check`，并用同一个二进制现场编译 `.srs` 来验证 `rule_set` 引用。

## 2.0 变更

**破坏性变更**，升级前请阅读：

- **移除 mihomo 内核支持**：不再附带 `/usr/bin/mihomo`，没有内核切换、没有在线内核更新、没有 MetaCubeX 升级镜像、没有 mihomo 专用规则 Provider 路径。`core_type` / `core_mode` 两个 UCI 键由 `uci-defaults` 自动删除。
- **内核来自 feed**：`/usr/bin/sing-box` 由 `sing-box` 包提供，升级走 `apk upgrade sing-box` / `opkg install sing-box`。包内不再有第二份二进制，也不存在"插件版本绑死内核版本"的问题。
- **版本门槛**：`>= 1.15.0-alpha13`。生成的文档用到 `bypass` 路由动作（1.13+，仅 Linux + `auto_redirect`）与 1.15 的 rule-set schema；低于该版本会拒绝启动核心并在状态页给出原因，而不是静默丢规则。
- **TUN 模式 ACL 生效**：此前 TUN 为三层接管，`inet flclash` 链看不到 LAN 流量，白/黑名单在 TUN 下失效。2.0 把同一份 ACL/绕过策略渲染成 sing-box 的 `bypass` 预匹配规则，两种数据面语义一致。
- **端口范围可收敛**：新增 `proxy.port_mode`（`all` / `common` / `custom`）+ `port_list`。默认仍是全端口，但 `common` 只代理 80/443/8080/8443，其余在内核层就绕过，避免 P2P、游戏、VoIP、IPTV 被一并劫持。
- **Geo 数据随 `keep.d` 保留**：`.srs` 不再在每次 sysupgrade 后重新下载。

## 功能

- **HTML5 WebUI**（`:9098/flclash/`，与 LuCI 共享同一后端）：主导航包含 **仪表盘 / 代理 / 配置 / 连接 / 工具**，工具页内含 **DNS 查询 / DNS 引擎 / 日志 / 规则 / 设置 / 备份与恢复 / 配置混入 / 访问控制** 子视图。
- **原生 LuCI 应用**（Client-side MVC，五视图）：
  - **客户端设置**：总开关、手动指定节点、运行模式（rule / global / direct）、透明代理模式（off / redirect / tproxy / tun）、**代理端口范围**、IPv6 策略、QUIC 策略、监听端口、LAN ACL（all / allow / block，IP·CIDR·MAC）、绕过网段与端口、路由器本机接管、硬件卸载自动关闭、分流 DNS。
  - **订阅与配置**：订阅 URL / 分享链接（ss / ssr / vmess / vless / trojan / hysteria / hysteria2 / tuic / anytls）导入、本地导入、自动更新周期、流量与到期展示、配置切换与应用、原始 YAML 编辑与校验。每份订阅保存 `p<id>.yaml` 源与 `p<id>.singbox.json` 原生配置；导入是离线转换。
  - **代理组与节点**：组切换、单节点/整组测速、按延迟排序；切换时并行关闭在途连接并清空 fake-ip 缓存。
  - **高级设置**：分五页签——**运行时**（GOMEMLIMIT / GOGC）、**DNS 引擎**（分流/缓存/规则源/审计/手动解析与内核 DNS 生成）、**配置混入**（`mixin.yaml` 深合并）、**规则与提供者**（规则列表检索与更新）、**快照备份**（创建/下载/恢复/删除/上传）。
  - **服务状态**：内核/API/接管状态轮询、站点连通性测试、双栈出口 IP 与归属、内核版本与版本门槛、环境体检（kmod/TUN/IPv6/CA/时钟/fw4/dnsmasq/tmpfs）、结构化实时日志、免密跳转 Dashboard/WebUI。
- **三种接管路径统一收敛**：REDIRECT / TPROXY / TUN 由 Rust 规则引擎（`flclash-api --rules sync`）幂等收敛；硬件卸载按原值快照并还原；核心异常退出自动清理残留。
- **DNS 全部由原生引擎处理**：dnsmasq 指向 `:1055` 的 Rust/Tokio 引擎；引擎完成国内/国外分流、缓存、规则订阅、广告/AAAA 屏蔽、ECS 与故障转移，代理域名仍转发核心 `:1053` 以保留代理分流（内核固定 Redir-Host，Fake-IP 已禁用）。dnsmasq 的 `strict-order` 原生上游是第二层兜底。
- **节点地址解析**：订阅自带的 `proxy-server-nameserver` 只用于解析**当前订阅**的节点域名，直连、不经代理，避免“解析节点依赖节点”的循环；端点主机名由国内 DNS 引导。订阅未提供时使用国内/直连 DNS 兜底，且绝不借用其它订阅的解析器或缓存。
- **WAN 侧收口**：`fw4` include 永久拒绝非 LAN 访问 `7892/7893/7894/1053/1055/9098`，WebUI/API 的 WAN 开关独立控制。
- **`sysupgrade` 保留**：订阅、mixin、`api.secret`、UCI 与 Geo 规则集跨升级保留。

## 快速开始

### 安装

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

从 1.x 升级：直接安装新包。`uci-defaults` 会删除 `core_type`/`core_mode`，保留订阅、mixin 与 `api.secret`；旧 `/usr/bin/mihomo` 若存在会在下次升级时由包管理器清理（本包不再声明该文件）。

服务实例：

| procd 实例 | 开机自启 | 说明 |
| --- | --- | --- |
| `api` | ✅ | WebUI + Rust 后端（`9098`） |
| `core` | 由 `flclash.main.enabled` 决定 | sing-box；默认不自启 |
| `converge` | ✅ | 60 秒收敛循环（接管自愈） |

安装后：LuCI → **服务 → FlClash** → 启动内核 → 导入订阅 → 选择接管模式 → 保存并应用。

## 架构

```text
浏览器 ─► LuCI（client / profiles / node / advanced / status）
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
| `1053` | `*` | 内核 DNS |
| `1055` | `*` | 原生 DNS 引擎（dnsmasq 唯一上游） |
| `9098` | `0.0.0.0` | `/flclash/api` + `/flclash/` |

接管时 `allow-lan` 被强制为 `true`（REDIRECT 的目的地址是接口地址），因此 WAN 侧必须由 fw4 include 收口。

## 防火墙规则

两套数据面，同一份策略：

| 维度 | REDIRECT / TPROXY | TUN |
| --- | --- | --- |
| nft 归属 | 插件自建 `table inet flclash` | sing-box 自建 `table inet sing-box`（`auto_redirect`） |
| 链 | `prerouting_dns`(nat,-10)、`prerouting_tcp`(nat,+10) 或 `prerouting_tcp_tproxy`(filter,mangle-10)、`prerouting_udp`(filter,mangle-10)、`output_tcp`(nat,-10)、`v6_block`/`v6_output_guard` | 插件不写劫持链，只保留 `output_tcp` 与 IPv6 泄漏守卫 |
| LAN 范围 | `iifname { <ubus 探测到的 LAN 接口> }` | 由 TUN 的 `route_exclude_address` + `bypass` 规则决定 |
| ACL | nft `accept`（block）/ 反向集合（allow） | sing-box `bypass` 预匹配（`source_ip_cidr` / `source_mac_address` + `find_neighbor`） |
| 绕过 | `bypass_cidr`/`bypass_port` → `accept` | 同名字段 → `{"action":"bypass"}` |
| 端口范围 | `tcp/udp dport { … }`（`port_mode`） | `{"port":[…],"invert":true,"action":"bypass"}` |
| 本机流量 | `output_tcp`：CORE_MARK/回包/私网/SSH/回环端口豁免后 `redirect` | sing-box 自管 `auto_route`，插件仍保留 `output_tcp` 供 mark 兜底 |
| IPv6 | `proxy` 双栈 / `off` 下发 `drop` 链 / `direct` 不劫持 | 同上，另加 TUN 地址族 |

关键点：

- **`bypass` 是内核级排除**。它只在 Linux + `auto_redirect` 下生效，命中时包根本不进 sing-box 用户态，等价于 nft 的 `accept`，但省掉一次内核/用户态拷贝。在 REDIRECT/TPROXY 下没有 `auto_redirect`，规则被内核跳过，由 nft 决定。
- **端口策略默认 `all`**，与 1.x 行为一致；`common` 只放行 80/443/8080/8443，并把 `port_list` 之外的端口在预匹配阶段排除。`53` 不进 `common`：filter/mangle 优先级高于 nat，劫持 53 会抢在 DNS 引擎之前；`22` 由 SSH 豁免单独处理。
- **失败即回滚**：`apply_plan` 先 `nft -c` 干跑，再落表；TPROXY 的 `fwmark` 规则加不上则整体回退（否则表现成完全断网）；nft 落表失败会同步做 `dns_off`，不留指向死监听器的劫持。
- **归属判定**：清理只删自己的 `table inet flclash`，且在其他内核（`table 2022`/`Meta`/`inet sing-box`）存在时只做增量更新，不误杀别人的规则。

## 配置项

`/etc/config/flclash`，七个 section：`main` / `probe` / `proxy` / `dns` / `api` / `webui` / `update`。常用键：

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `main.enabled` | `0` | 是否自启核心 |
| `main.mode` | `rule` | rule / global / direct（转换期烘焙进路由表） |
| `main.mixed_port` | `7892` | 混合代理端口 |
| `main.interrupt_connections` | `1` | 切换节点/分组时是否中断已有连接 |
| `probe.concurrency` | `8` | 异步探针并发数（默认 8，最大 16） |
| `probe.timeout_ms` | `5000` | 探针默认超时（毫秒） |
| `proxy.mode` | `off` | off / redirect / tproxy / tun |
| `proxy.port_mode` | `all` | all / common / custom |
| `proxy.port_list` | – | `custom` 时的端口列表 |
| `proxy.ipv6` | `proxy` | proxy / off / direct |
| `proxy.quic` | `proxy` | proxy / reject / bypass |
| `proxy.acl_mode` | `all` | all / allow / block（两种数据面都生效） |
| `proxy.local_takeover` | `1` | 路由器自身 TCP 出站接管 |
| `proxy.auto_disable_offload` | `1` | 接管期间关闭硬件卸载并按快照还原 |
| `dns.guard_port` | `1055` | 原生 DNS 引擎监听端口 |
| `dns.engine_mode` | `compat` | compat / safe |
| `dns.foreign_via` | `core` | core（经 sing-box DNS）/ direct（直连 foreign_dns） |
| `dns.rule_preset` | `loyalsoldier` | none / loyalsoldier / full（规则源预设） |
| `dns.rule_update_hours` | `12` | 在线 DNS 规则自动更新间隔（小时） |
| `dns.cache_size` | `20000` | 缓存条数 |
| `dns.cache_lazy_ttl` | `604800` | 乐观缓存时长（秒） |
| `dns.block_qtypes` | `1` | 屏蔽非主流/冗余查询类型 |
| `dns.block_aaaa` | `0` | 屏蔽 AAAA 记录 |
| `dns.block_ads` | `0` | 广告规则源开关 |
| `dns.prefer_v4` | `0` | 有 A 记录时不返回 AAAA |
| `dns.ecs` | – | 国外查询的 EDNS Client Subnet |
| `api.require_secret` | `1` | 缺失/过短 secret 时拒绝启动 API |
| `webui.wan_access` | `0` | 是否允许 WAN 侧访问 WebUI/API |
| `update.geo_auto_update` | `1` | Geo/.srs 自动更新开关 |
| `update.geo_update_hours` | `24` | Geo/.srs 自动更新间隔（小时） |

## API 总览

`flclash-api` 在 `9098` 暴露 `/flclash/api/*`（REST + WebSocket），LuCI 的 rpcd 对象只做校验与转发。核心端点：

```text
# 公开 / 实时
GET  /version                    # 核心与后端版本（免鉴权）
GET  /ws                         # WebSocket 实时订阅（支持 token/header 鉴权）

# 状态、服务与配置
GET  /status /core /core/capabilities /memory /system/proxy /diagnostics /ws/stats
POST /service/{action} /ipinfo/refresh
GET  /config                     PUT/PATCH /config     POST /config/validate
GET  /mixin                      PUT/PATCH /mixin
GET  /client/allow-insecure      PUT /client/allow-insecure
GET  /tasks /tasks/{id}

# 透明代理与 ACL
GET  /proxy                      PUT /proxy/mode     POST /proxy/{action}
GET  /proxy/acl                  PUT /proxy/acl

# 订阅与配置
GET  /profiles                   POST /profiles/import /profiles/import-local /profiles/update-all
POST /profiles/{id}/apply /profiles/{id}/update
PATCH/PUT/DELETE /profiles/{id}  GET/PUT /profiles/{id}/raw

# 代理组、测速与探针
GET  /proxies                    POST /proxies/select /proxies/delay /proxies/group-delay
GET  /probe/capabilities         POST /probe/batch /probe/cancel /probe/direct

# 规则、连接与日志
GET  /rules /providers/proxies /providers/rules
POST /providers/proxies/{name}/update /providers/rules/{name}/update
GET  /connections                DELETE /connections/{id}
GET  /logs /logs/raw             POST /logs/clear

# 备份与 Geo
GET/POST /backup                 GET /backup/download/{name}  DELETE /backup/{name}
POST /backup/restore /backup/upload
GET/POST/PUT /system/geo         # 只更新/配置 Geo/.srs；内核随 feed 升级

# DNS 与原生 DNS 引擎
GET  /dns/config /dns/resolve /dns/queries     POST /dns/flush
GET  /dns/engine                 # 引擎状态、缓存、上游、规则、审计计数
GET  /dns/engine/queries         # 查询审计环（limit/q）
POST /dns/engine/flush           # 清空缓存
POST /dns/engine/reload          # 重载 UCI/规则
POST /dns/engine/rules/update    # 立即拉取在线规则源
POST /dns/engine/config          # WebUI 可调项写回 UCI
GET  /dns/engine/resolve         # 经引擎手动解析
```

`/core` 只报告状态（`source=feed`、`singbox_version`、`version_ok`）；2.0 起**没有** `/core/switch` 与 `/core/update`，请求会得到 404。

## 构建与 CI

CI 的 `rust-tests` 作业会下载与依赖同版本的 sing-box 二进制，把转换器的四种输出交给 `sing-box check`（含现场编译的 `.srs`），schema 回归在合并前就会失败，而不是在路由器上。

- **`flclash-api`**：官方 Rust SDK（`rustup` + `rust-std` musl、`rust-lld`）交叉编译，`cargo test --locked` 作为发布门槛；两架构（`aarch64-unknown-linux-musl`、`x86_64-unknown-linux-musl`）。
- **sing-box**：CI 不再下载内核，也不打 `MIHOMO_*`/`SINGBOX_VERSION` 产物；包只声明依赖。
- **包组装**：OpenWrt/ImmortalWrt SDK 只做 assemble/sign（`.apk` on 25.x，`.ipk` on 23.05/24.10），`Build/Compile` 只生成 `.lmo`。
- **Geo**：CI 只取 `geoip-cn.srs` / `geosite-cn.srs`；Clash 的 `.dat`/`.metadb` 已随 mihomo 一起移除（省约 30 MB）。
- **Actions**：全部使用 Node24 原生版本（`checkout@v7`、`upload-artifact@v7`、`download-artifact@v8`）。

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

## 兼容性与限制

- **架构**：`aarch64_cortex-a53`、`x86_64`（CI 覆盖 ImmortalWrt 25.12/SNAPSHOT、OpenWrt 25.12/24.10/23.05）。
- **内核**：只支持 sing-box ≥ 1.15.0-alpha13（feed 包）。mihomo 配置不再能直接运行，导入的 Clash 订阅会转换为 sing-box 文档。
- **TUN 协议栈不可选**：1.15 内置单一协议栈，`stack` 弃用、1.17 删除；插件不再输出该键，UI 也不再提供选择（`gvisor`/`system` 的差异在这个版本已无意义）。
- **Fake-IP 已禁用**：内核固定 Redir-Host，避免核心重启/下游缓存导致合成地址残留；域名分流由引擎与 sniffer 完成。
- **`runtimeMode` 不可切换**：sing-box 的 clash_api 没有 global/direct 运行期开关，`main.mode` 在转换时烘焙；改模式需要重新应用配置。
- **本机 UDP 未接管**：`output_tcp` 只处理路由器自身 TCP；本机发出的 QUIC/UDP 走直连。下挂设备的 UDP 由 `prerouting_udp` 接管。
- **不提供内核在线更新**：内核由包管理器负责，插件只做版本门槛检查。

## 目录结构

```text
luci-app-flclash/
├── Makefile                     # 单包定义 + feed 依赖
├── htdocs/luci-static/resources # 原生 LuCI 五视图 + rpcd/ubus 封装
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
