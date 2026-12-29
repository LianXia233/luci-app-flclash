<div align="center">

# FlClash for OpenWrt / ImmortalWrt

**单包 APK/IPK · 仅 sing-box（跟随 feed 版本） · Rust 原生规则/DNS 引擎 · 原生 LuCI 多视图 + HTML5 WebUI**

<a href="https://github.com/LianXia233/luci-app-flclash/releases"><img alt="version" height="20" src="https://img.shields.io/badge/version-2.2.19-0f766e?style=flat-square"></a>
<a href="LICENSE"><img alt="license" height="20" src="https://img.shields.io/badge/license-GPL--3.0--only-0f766e?style=flat-square"></a>
<a href="#兼容性与限制"><img alt="arch" height="20" src="https://img.shields.io/badge/arch-aarch64__cortex--a53%20%7C%20x86__64-0891b2?style=flat-square"></a>
<a href="https://github.com/LianXia233/luci-app-flclash/actions/workflows/build-apk.yml"><img alt="CI" height="20" src="https://img.shields.io/github/actions/workflow/status/LianXia233/luci-app-flclash/build-apk.yml?style=flat-square&label=CI"></a>

[功能](#功能) · [最近更新](#最近更新) · [快速开始](#快速开始) · [架构](#架构) · [防火墙规则](#防火墙规则) · [配置](#配置项) · [API](#api-总览) · [故障排查](#故障排查) · [兼容性](#兼容性与限制)

</div>

---

FlClash 的 OpenWrt 移植：把 **[SagerNet/sing-box](https://github.com/SagerNet/sing-box) 内核**、**Rust/Tokio API 与原生规则/DNS 引擎**、**原生 LuCI 多视图**与 **HTML5 WebUI** 装进**一个包**（OpenWrt 25.x / ImmortalWrt 为 `.apk`，23.05 / 24.10 为 `.ipk`）。

**2.0 起只支持 sing-box**，且内核不再随包附带：`sing-box` 是 feed 里的软件包（`+sing-box`，`>= 1.15.0-alpha13`），由固件的包管理器安装与升级。插件只负责生成配置、接管数据面、提供界面。

订阅只需导入一次。后端把订阅归一为 Clash `config.yaml`（仅作中间格式），再结构化转换为 sing-box 原生 JSON（节点、组、规则、DNS、TUN、LAN DNS 入站）。生成结果在应用与启动前都过 `sing-box check`，被拒绝的配置不会覆盖正在工作的内核。

## 功能

- **HTML5 WebUI**（`:9098/flclash/`，与 LuCI 共享同一后端）：主导航包含 **仪表盘 / 代理 / 配置 / 连接 / 工具**，工具页内含 **DNS 查询 / DNS 引擎 / 日志 / 规则 / 设置 / 备份与恢复 / 配置混入 / 访问控制** 子视图。DNS 引擎页分组展示机场 DoH、规则预设说明与运行错误，长 URL 自动折行并缓存轮询渲染结果。代理页保留策略组标签（仅作筛选，不阻断点击）并标注节点所属订阅，支持按订阅过滤与跨订阅直接点选节点。
- **原生 LuCI 应用**（Client-side MVC，四视图）：
  - **客户端设置**：顶部运行状态概览卡（内核/接管状态、版本与端口、API/自启徽标、WebUI 入口），下方按「内核设置 / 透明代理 / 局域网访问规则 / WebUI 面板设置」视觉分组；布尔项采用左文右开关布局，普通输入/下拉统一控件宽度，适配桌面、平板与手机（无横向溢出，底部保存栏不遮挡末行）。手动指定节点为单一下拉跨订阅列出全部节点（按 `<optgroup>` 标注订阅归属，提示行显示当前来源订阅；选中其他订阅的节点时先自动切换所属订阅再按名称选节点），另有运行模式（rule / global / direct）、透明代理模式（启用代理时默认 TPROXY；off / redirect / tproxy / tun）、**代理端口范围**、IPv6 策略、QUIC 策略、监听端口、LAN ACL（all / allow / block，IP·CIDR·MAC）、绕过网段与端口、路由器本机接管、硬件卸载自动关闭、分流 DNS。
  - **订阅与配置**：卡片式订阅列表（源地址脱敏展示、流量进度条、节点/规则/到期/自动更新摘要与行内操作按钮），顶部当前订阅下拉选择 + 显式应用；支持订阅 URL / 分享链接（ss / ssr / vmess / vless / trojan / hysteria / hysteria2 / tuic / anytls）导入、本地导入、自动更新周期、流量与到期展示、原始 YAML 编辑与校验；桌面与手机自适应无宽表挤压、无横向溢出。每份订阅保存 `p<id>.yaml` 源与 `p<id>.singbox.json` 离线转换缓存；缓存不预先合并全局 mixin，显式应用订阅时再做最终合并与预检。订阅卡片直接展示最近一次更新错误。删除当前使用的订阅会清除残留预选并自动切换到剩余订阅，删除后对应订阅的节点即从可选列表移除。
  - **高级设置**：分五页签——**运行时**（GOMEMLIMIT / GOGC、代理与 Geo 自动更新）、**DNS 引擎**（分流/缓存/规则预设与规则源、查询过滤胶囊开关、DNS 状态与手动解析；机场下发 DoH 独立区块逐条展示、动态列表占位提示）、**混入配置**（`mixin.yaml` 校验/编辑与深合并）、**规则与 Geo**（Geo 规则集与规则检索；sing-box 使用本地 `.srs`）、**快照备份**（创建/下载/恢复/删除/上传）。表单统一分组标题与左文右开关布局，数据表在窄屏保持真表格并在卡片内横向滚动；混入配置与快照备份页自动隐藏底部 UCI 保存栏。
  - **服务状态**：紧凑状态头卡（内核/接管徽标与服务操作按钮）、左右等高平衡的「网络连通性」单行测试表与「出口 IP（刷新按钮入卡头、Cloudflare trace 折叠详情）+ 版本与更新」组合列、三列定宽徽标对齐的环境体检与内存条形卡、结构化实时日志（手机端工具栏紧凑网格排布，窄屏无横向溢出）。覆盖功能：站点连通性测试、双栈出口 IP 与归属、内核版本与版本门槛、环境体检（kmod/TUN/IPv6/CA/时钟/fw4/dnsmasq/tmpfs）、内核关键端口占用预检（mixed/redir/tproxy/DNS 被占用时写 daemon.warn 日志，便于定位 sing-box 启动失败）、结构化实时日志（常规直连重试按 WARN 呈现）、免密跳转 Dashboard/WebUI。日志默认按北京时间显示完整日期与时间，最新一行在最上面，文件缓冲上限固定 256 KiB；冷启动时内置 SNTP 兜底校时（依次查询 ntp.tencent.com、time.cloudflare.com、ntp.aliyun.com），时钟明显偏差才写入系统时间，校时结果按 INFO/WARN 分类写入日志而不计入 ERROR；常规时钟漂移交给系统 `sysntpd` 维护，避免重复校时与误报。**订阅更新**由后端统一执行：手动“全部更新”与自动更新都会逐条写入带 `profile.update` / `profile.auto` 分类的日志，可在日志页按“订阅更新”筛选；批量更新采用有限并发一次完成全部订阅，并实时上报任务进度。代理启用状态以 `proxy.enabled` 为准：旧配置若把运行模式（rule / global / direct）误写入 `proxy.mode`，UBUS 与 LuCI 状态页会自动回退为 `tproxy` 显示，不会把运行中的代理误报为关闭。
- **三种接管路径统一收敛**：默认 TPROXY（TCP + UDP），兼容 REDIRECT / TUN，由 Rust 规则引擎（`flclash-api --rules sync`）幂等收敛；硬件卸载按原值快照并还原；核心异常退出自动清理残留。
- **DNS 全部由原生引擎处理**：dnsmasq 指向 `:1055` 的 Rust/Tokio 引擎；引擎完成国内/国外分流、缓存、规则订阅、广告/AAAA 屏蔽、ECS 与故障转移，代理域名仍转发核心 `:1053` 以保留代理分流（内核固定 Redir-Host，Fake-IP 已禁用）。dnsmasq 的 `strict-order` 原生上游是第二层兜底；其 DoH 上游按 IP、DoT 上游按 853 端口在 OUTPUT mangle 标记为核心出站，绕过本机代理接管，避免域名型 DoT 上游被重定向。国内上游默认优先腾讯 DoT `tls://dot.pub`（独占 300ms 优先窗口，超时或失败再并发回退 `223.5.5.5` / `doh.pub`），DoT 上游复用持久 TLS 连接池（每个上游 key 最多 4 条、空闲 25 秒回收，连接被服务端关闭时自动重建重试）。在线规则源下载附带 `User-Agent`，直连失败会等待本地 mixed 端口就绪后经代理最多重试 3 次，错误摘要保持中文短句。
- **DNS 缓存硬上限 2 分钟**：引擎对每条应答的新鲜 TTL 与乐观（stale）窗口合计强制钳制在 120 秒内，并对 dnsmasq 下发 `min-cache-ttl=0` / `max-cache-ttl=120` / `use-stale-cache=0`，覆盖固件默认的 1 小时陈旧缓存。CDN 返回的失效 IP 最多驻留 2 分钟即被刷新，避免上游已移除的节点仍被 `DIRECT` 出站反复拨号并刷 `i/o timeout` 报错。
- **直连超时 IP 自动剔除**：日志跟随器解析 sing-box 的 DIRECT 拨号超时日志——既支持 IP 形式 `open connection to <ip>:<port> using outbound/direct[DIRECT]: dial tcp <ip>:<port>: i/o timeout`，也支持域名形式 `open connection to <host>:<port> using outbound/direct[DIRECT]: (dial tcp <ip1>:<port>: i/o timeout | dial tcp <ip2>:<port>: i/o timeout)`，逐个取 `dial tcp` 后的目标 IP（含 `no route to host` / `network is unreachable`，不含 `connection refused` 与代理拨号），记入短期失效表（`dns.failed_ip_ttl`，默认 300 秒）。对反复出现的直连 `connection refused`，另按 `(IP, 端口)` 计数：60 秒内达 3 次后以 120 秒退避 TTL 加入 nft 逃生集合，单次的 RST 不会误伤正常地址。DNS 引擎在返回应答（直连、缓存命中、后台刷新）前，若该域名还存在健康的 A/AAAA 记录，则从 wire 报文里移除失效地址并重算各段计数（重建时解压所有名称压缩指针）；若全部地址都失效则原样返回，避免把域名解析成空应答。这样上游仍发布多个 A 记录、其中一个是坏节点时，客户端只会拿到可用地址，从源头减少反复的直连超时报错。
- **直连失败 IP 自动代理逃生**：同一批失效 IPv4 还会按 TTL 动态加入 nft `failed_direct_v4` 集合，LAN 发往该地址的 TCP 80/443/8080/8443 流量会被重定向到独立 `escape-in` 入站，由 sing-box 直接交给当前代理组兜底（不重启内核、不等待 DNS 缓存过期）；例如 5G 出口无法直连的单 A 记录 CDN IP（`qpic.cn` 等）首次超时后，后续请求自动经代理完成。元素到期自动移出集合，直连恢复后自动回到直连路径；TUN 模式与直连（direct）运行模式不受影响，TPROXY 模式通过独立的 nat prerouting 链实现同样的 TCP 逃生。若短时间内大量不同目标同时超时，会识别为上游短时中断并触发风暴熔断，清空集合并暂停记录 60 秒，避免污染后续直连路径。
- **节点地址解析**：订阅自带的 `proxy-server-nameserver` 只用于解析**当前订阅**的节点域名，直连、不经代理，避免“解析节点依赖节点”的循环；端点主机名由国内 DNS 引导。订阅未提供时使用国内/直连 DNS 兜底，且绝不借用其它订阅的解析器或缓存。
- **连通性诊断增强**：节点域名保留在运行配置中，由 sing-box 通过机场私有 DoH 在拨号时按 TTL 重新解析（`ipv6-prefer` 节点仅在 IPv6 开启时使用 `prefer_ipv6`；IPv4-only 部署统一强制 `ipv4_only`），机场轮换节点 IP 不再导致全部超时；节点卡片显示解析出的地址族与主机地址，`ipv6-prefer` 节点超时时直接提示“IPv6 出口?”，而不是笼统的“超时”。环境体检新增 `ipv6_egress` 探测（只读访问公共 IPv6 anycast），出口不通时给出与 ipv6-prefer 节点的关系说明。日志按 `dial-ipv6 / dial-ipv4 / dns-ipv6 / dns / node-error` 分类，日志页可按类型过滤。
- **切换后出口校验与兜底**：显式切换订阅后会经 mixed 端口实测外网连通性；失败不会自动回滚（保持强制切语义），但会写入带 `profile.apply` 分类的告警并指明 `config.yaml.last-good` 手动回退路径，避免“切了却上不了网”无从排查。
- **WAN 侧收口**：`fw4` include 永久拒绝非 LAN 访问 `7892/7893/7894/7895/1053/1055/9098`；`webui.wan_access=0` 时 `flclash-api` 同时绑定 LAN 地址（无 LAN 地址则 `127.0.0.1`），不监听 `0.0.0.0`，WAN 开关打开后才绑定全部接口。
- **`sysupgrade` 保留**：订阅、mixin、`api.secret`、UCI 与 Geo 规则集跨升级保留。
- **域名规则优先级**：`mixin.yaml` 的 `rules` 会在合并时前置于订阅规则；固定层仍会注入 `GEOSITE,cn,DIRECT` 兜底，但只插在**显式 DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/DOMAIN-REGEX/DOMAIN-SET 规则之后**，因此 `rules: [ {DOMAIN-SUFFIX,googlevideo.com,节点选择} ]` 这类手写覆盖可以真正生效；广义 `GEOSITE` / `GEOIP` / `MATCH` 代理规则仍位于 CN 兜底之后，避免订阅中的宽泛规则误吞国内流量。全局 mixin 中指向当前订阅不存在出口的 `rules` 仅在本次应用时自动跳过并发布 `config.mixin.skipped` 事件（不改写 `mixin.yaml`，切回原订阅仍恢复生效），不再阻断切换订阅，也不影响其他订阅的后台更新、导入和离线缓存生成；订阅自身规则的出口校验保持严格。
- **诊断包脱敏**：公共 DNS 地址保持可读；机场私有 DNS、节点 `server` 域名/IP、订阅与节点链接会按上下文脱敏，并清理 URL userinfo、查询凭据以及路径中的 UUID/长 token。已识别的机场主机会在后续日志中一并替换，避免同一域名或 IP 从连接日志再次泄露。

## 最近更新

### 2.2.19

- **客户端设置页响应式排版与双语统一**：新增运行状态概览卡（轮询仅更新文本不重建 DOM）、分组标题与胶囊开关；统一控件宽度、WebUI 密钥编辑区与手动节点来源提示；针对手机/平板收紧底部悬浮保存栏并预留底部空间；补齐英文 msgid 与中文翻译并同步预编译 `.lmo`。

- **节点选择与订阅切换解耦**：LuCI 移除独立代理组页并改为按订阅分组的单下拉直选；WebUI 支持跨订阅直选与订阅筛选；切换时自动跳过指向缺失出口的全局混入规则；删除当前订阅自动切换后备订阅。

- **兼容上游 dnsmasq 后台 DHCP 冲突探测，消除 LAN IPv4 静默丢失（r4/r5）**：上游新版 `dnsmasq.init`（`64bac47f4b` 等）改为后台 `udhcpc` 探测网段内是否有其它 DHCP 服务器，探测完成并 reload 后才写入 `dhcp-range`，而 `stop_service` 会清空探测目录、非开机首次启动也不再保留 `DHCPBOOTMAX` 自愈定时器。此前插件在 `converge` 收敛、UCI 提交后补拉、profile 切换清缓存三条路径上会叠加多次 `/etc/init.d/dnsmasq restart`，打断/作废刚拉起的探测，导致 dnsmasq 只在 TCP `:53` 监听却永久不写 `dhcp-range`（设备连上 WiFi 只有 IPv6、拿不到 IPv4）。现在：① 所有 FlClash 触发的 dnsmasq 重启统一走专用跨进程文件锁（`/var/run/flclash/dnsmasq-restart.lock`）与 10 秒冷却，冷却期内推迟的配置变更写入 `pending` 标记由后续 converge 补做；② 重启前先等待在途探测（最长 4 秒）自然完成并清理死进程孤儿 `.probing`；③ 健康判定不再只看 TCP 53，在 UCI LAN 段启用 DHCPv4（未设 `ignore=1` 且 `dhcpv4` 非 `disabled`）时同时核验 UDP 67 监听与运行配置 IPv4 `dhcp-range`，converge 每轮轻量巡检、缺失时串行做一次带 45 秒冷却的有界自愈重启（不修改用户 `force` 等 UCI 配置；可通过 `flclash.proxy.dhcp_guard='0'` 关闭自愈）；④ profile 切换清 DNS 缓存改走同一锁与冷却入口（刚重启过则直接跳过），去掉 15 秒 `kill_on_drop` 强杀 init 脚本的路径。

- **核心日志管道去重与系统日志防洪（r3）**：此前 sing-box 日志同时走两条路——控制器 `/logs` 流（`flclash-api` 折叠）与 procd `stdout/stderr` 原始转发进 syslog（`logring` 再 tail 一遍），同一条拨号错误被记录两次，且瞬断时每秒数十条未折叠的 `sing-box[...]: ERROR` 会直接冲爆 `logread` 缓冲区，把网络/DHCP/UPnP 等系统日志挤出。现在 256 KiB 日志环（LuCI 原始日志页 `/logs/raw`）直接接收 `record_core_log` 已按 15 秒窗口折叠并脱敏的控制器核心日志（标签 `flclash-core`），syslog 监听只收 `flclash-api` 自身日志；init.d 核心实例默认 `stdout 0` / `stderr 0` 不再向系统 syslog 直写原始输出（新增 UCI `main.core_log_syslog`，设为 `'1'` 可切回旧行为，日志环同样自动去重）。控制器流上的断流熔断、失败 IP 逃生判定与折叠逻辑不受影响。

- **消除 dnsmasq 双重重启竞争（r2）**：收敛时 `uci commit dhcp` 本就会触发 procd `config.change` 完整重启 dnsmasq，此前紧接着又执行一次 `/etc/init.d/dnsmasq restart`，两路重启叠加会把 procd 实例打成 `inactive`（DNS/DHCP 静默停摆）；现在 UCI 提交后只等待 procd 收敛并用幂等 `start` 兜底，非 UCI 路径的 `dnsmasq_restart` 也去掉连续 `stop`/`start` 循环，优先幂等 `start`。

- **修复闲鱼 / QQ 等功能异常（预设拦截误伤与开关语义对齐）**：此前 `rule_preset=plus` / `full` 无视 `block_ads=0` 强行加载约 21.8 万条 `reject.txt` 拦截规则，把 QQ（Beacon/Bugly/Galileo/RMonitor）、闲鱼与淘宝调度中心 `amdc`、B 站 `httpdns`、豆包 `opt` 等功能域名一并拦截。现在预设来源中的 `block` 类别只在开启“启用广告屏蔽”时加载；用户手动填写的 `rule_block` 自定义列表不受影响、始终生效。`rule_preset` 的 `plus` 选项同步补齐到 API 校验、LuCI 下拉框与 WebUI 选择器。
- **拦截与空应答改用 NODATA + SOA 60 秒负缓存**：广告/拦截规则、`block_qtypes`、`block_aaaa`/`ipv6_off` 和 `prefer_v4` 的合成应答统一改为空 `NOERROR`（NODATA）并附带 root SOA（TTL=60），避免 NXDOMAIN 触发客户端 HTTPDNS 回退、搜索后缀补全以及无 SOA 时的 2.5 秒级疯狂重查；多段 `*.lan` 搜索后缀泄漏（如 `*.qq.com.lan`）在引擎内直接本地应答、不再泄漏到公网 DoT。
- **代理 IPv6 关闭时自动过滤 AAAA + nft 立即回绝防黑洞**：当代理 `ipv6` 为 `off` 时，引擎自动对 AAAA 返回带 SOA 的 NODATA（审计标签 `ipv6-off`，不改用户 `block_aaaa` 开关值），堵住 LAN 53 端口被 nft 直接重定向到引擎、绕过 dnsmasq `filter-AAAA` 的缺口；nft `v6_block` 与 `v6_output_guard` 的兜底规则由静默 `drop` 改为 `reject with icmpv6 type admin-prohibited`，让残留 IPv6 缓存的客户端在毫秒级回退 IPv4，不再卡 3–12 秒 TCP 重传。

### 2.2.18

- **彻底移除 curl 采样子进程**：`/traffic` 与 `/logs?level=info` 改为进程内 `reqwest` 流式读取（强制 `no_proxy()`，Bearer Secret 仅驻留内存），不再生成 `/tmp/flclash-curl-*.cfg` 鉴权临时文件，也不再在异常退出后遗留密钥；安装、启动与卸载时顺带清扫旧版本残留。常驻进程数、文件描述符与上下文切换同步下降。
- **反复 `connection refused` 分级逃生**：单个 RST 仍不进入 DNS 失败表；同一 `(IP, 端口)` 在 60 秒内被直连拒绝 3 次以上时，以 120 秒退避 TTL 推入 nft `failed_direct_v4` 交由代理逃生，冷却期内不重复升级，避免同一批失效边缘每两分钟重拨刷屏。
- **日志折叠降噪**：流式日志与 syslog 环的同类拨号错误折叠窗口由 5 秒延长至 15 秒，摘要行数量约降三分之二，API/订阅/核心生命周期日志不再被挤出 256 KiB 缓冲区。
- **收敛与轮询调频**：`sync_proxy` 与 `converge.sh` 错开 30 秒、同为 60 秒周期，避免争抢同一把锁；`/connections` 在无 WebSocket 订阅者时降至 8 秒、`/status` 降至 3 秒；服务重启后的延迟收敛增加带 generation 栅栏的重试，透明接管恢复窗口由最多 60 秒缩短到约 10 秒；init.d 的后台收敛作业主动关闭继承的 procd 锁描述符，避免与后续 `start` 形成自死锁。
- **时钟与 DNS 稳定性**：内置 SNTP 改为仅冷启动时钟异常时兜底，不再每 6 小时与系统 `sysntpd` 竞争并产生误报；core DNS 失活需连续 3 次探测失败才清缓存；guard fallback 不足 2 个时自动补齐公共 DNS。
- **IPv4-only 策略一致性**：UCI `main.ipv6=0` 时忽略订阅的 `ipv6-prefer` 标签，所有节点出站强制 `ipv4_only`，消除无 IPv6 出口时的 5 秒拨号超时。
- **监听收口与产物卫生**：`webui.wan_access=0` 时 API 绑定 LAN 地址（自动剥离 `network.lan.ipaddr` 的 CIDR 掩码，无 LAN 地址则回退 `127.0.0.1`），不再默认 `0.0.0.0`；init.d 将实际监听地址写入 `/var/run/flclash/api.listen`，rpcd 适配器据此寻址，避免与回环地址硬编码耦合；`main.allow_insecure=1` 启动时输出 TLS 校验风险告警；升级时仅保留最近一份手动 UCI 配置备份。

### 2.2.17

- **上游瞬断风暴熔断**：30 秒内出现 12 个不同直连目标超时时，判定为上游/WAN 整体中断而不是个别 CDN 地址失效。立即清空内存失败 IP 表和 nft `failed_direct_v4` 逃生集合，并暂停记录/过滤 60 秒，避免断网期间把数百个正常 IP 塞进逃生集合、在恢复后仍被强制绕代理或从 DNS 应答中剔除。状态接口新增 `failed_direct_outage_seconds` 字段，手动清空 DNS 缓存时也会同步清空 nft 逃生集合。
- **日志风暴折叠**：对 sing-box 重复的 `connection: open connection to ...` 拨号超时/拒绝日志按归一化签名折叠（IP、端口、消息 ID 和耗时都不参与签名）。5 秒窗口内首次出现立即保留，重复项只计数，窗口结束时输出一条带“已折叠 N 条”的汇总行；WebUI 结构化日志与 256 KiB syslog 日志环同时生效，避免短暂断网把 API/订阅日志全部挤出缓冲区。DNS 失败、TLS 与 API 等非重复拨号日志保持原样。

### 2.2.16

- **修复 IPv6 RA/DHCPv6/RDNSS 下发**：动态获取 LAN 全局/ULA 前缀并加入 nft `private_v6`，避免 IPv6 泄漏防护把 odhcpd 发往客户端的 RA、DHCPv6 和 DNS 应答丢弃；运营商前缀变化后规则签名同步更新。
- **NTP 默认源固定为** `ntp.tencent.com`、`time.cloudflare.com`、`ntp.aliyun.com`，内置冷启动校时顺序与系统 `ntpd` 保持一致。

### 2.2.15

- **DoT 上游连接池**：DNS 引擎复用已建立的 TLS 连接（每个上游 key 最多 4 条、空闲 25 秒回收；服务端关闭或连接过期时自动新建并重试），减少每次冷查询的 TLS 握手开销，实机平均解析耗时降至约 100ms。

### 2.2.14

- **LuCI 手动节点选择器**：改为“配置 / 代理组 / 节点”三行布局，修复下拉框占满整行、操作按钮错位的问题。
- **分流 DNS 动态列表**：新增行改为占位输入框提示，不再与已配置条目混淆。

### 2.2.13

- **DNS 规则源下载更稳**：请求附带 `User-Agent`；直连失败时等待本地 mixed 端口就绪，再经代理重试最多 3 次；错误信息压缩为中文短句并逐条展示，不再输出冗长的英文错误链。
- **DNS 引擎与长文本排版**：机场下发 DoH 用独立区块逐条展示（去掉重复小标题，保留状态徽标与完整 URL）；LuCI 与 WebUI 的 DNS URL、节点主机名自动折行；WebUI 的 DNS 引擎页分组展示规则预设与运行错误，并减少轮询时的重复渲染。

### 2.2.12

- **日志降噪与界面细节**：常规直连重试日志按 WARN 呈现，减少误报 ERROR；日志页与 WebUI/LuCI 的窄屏布局、Geo 规则表格和错误提示同步优化。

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
| `7895` | `*` | REDIRECT 直连失败 IP 代理逃生 |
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
- **失败即回滚**：`apply_plan` 先用 `nft -c` 校验候选规则集，通过后才删除旧表并落新表，避免规则集不兼容时先删后失败导致「无代理规则空窗」；TPROXY 的 `fwmark` 规则加不上则整体回退（否则表现成完全断网）；nft 落表失败会同步做 `dns_off`，不留指向死监听器的劫持。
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
| `proxy.mode` | `off` | off / redirect / tproxy / tun（启用代理时默认提升为 tproxy） |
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
| `dns.rule_preset` | `loyalsoldier` | none / loyalsoldier / full / plus（规则源预设；plus = Loyalsoldier direct+GeoX CN 并集 + block；预设 `block` 源仅在 `dns.block_ads=1` 时加载，手动 `rule_block` 始终生效） |
| `dns.rule_update_hours` | `12` | 在线 DNS 规则自动更新间隔（小时） |
| `dns.cache_size` | `20000` | 缓存条数 |
| `dns.cache_lazy_ttl` | `120` | 乐观缓存时长（秒），硬上限 120；新应答 TTL 与陈旧窗口合计不超过 2 分钟，避免失效 CDN IP 长期驻留导致 `DIRECT` 拨号超时 |
| `dns.failed_ip_ttl` | `300` | 直连超时 IP 过滤时长（秒，上限 3600，0 关闭）：sing-box 记录 `outbound/direct` 拨号超时后，引擎在同域名还有健康 A/AAAA 记录时剔除该失效地址，避免多 A 记录域名被反复拨到坏节点 |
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
# DELETE 删除当前激活订阅时返回 202 {taskId}：先清预选再自动应用剩余的第一份订阅

通过 `POST /profiles/{id}/apply` 切换订阅属于**显式操作**：候选配置先经预检，旧配置会备份到
`/etc/flclash/config.yaml.last-good`。与配置保存/自动更新路径不同，订阅切换不会因内核冷启动慢
（controller 在 15 秒内未就绪）而自动回滚——切换会给核心最多 45 秒预热，并保留新配置生效；
需要回退时用 `config.yaml.last-good` 恢复。切换后若旧的预选节点在新订阅中已不存在（策略组名或
节点名变化），该预选会被自动清除，避免每次启动都报“策略组不存在”。

# 代理组、测速与探针
GET  /proxies                    POST /proxies/select /proxies/delay /proxies/group-delay
GET  /node-catalog               # 各订阅 id/名称/active 及其节点名列表（跨订阅直选用）
# POST /proxies/select 的 group 可留空：后端按节点名自动定位包含它的 selector
GET  /probe/capabilities         POST /probe/batch /probe/cancel /probe/direct

# 规则、连接与日志
GET  /rules /providers/proxies
POST /providers/proxies/{name}/update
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

## 故障排查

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

- **QQ / 图片加载慢**：优先看 WebUI「工具 → DNS 引擎」的 `failed_direct_ips` 与规则下载错误；先清空缓存并触发规则更新。若日志仍有 `outbound/direct` 拨号超时，检查 TPROXY 逃生集合 `failed_direct_v4` 是否生效，以及 `dns.failed_ip_ttl` 是否被设为 `0`。
- **规则更新报错**：2.2.13 起下载失败会先直连、等待本地 mixed 端口后经代理重试最多 3 次，并把错误压缩为中文短句；持续失败时检查规则源可达性、mixed 端口 `7892` 与系统时间。
- **DNS 不解析 / dnsmasq 异常**：确认 `1055` 由 `flclash-api` 监听且 dnsmasq 运行；部署或重载后优先 `killall -HUP dnsmasq` 平滑重载，若进程缺失再执行 `/etc/init.d/dnsmasq start`，避免测试期间 DNS 短暂中断。
- **日志脱敏**：贴日志或诊断包前先确认机场私有 DNS、节点域名/IP、订阅链接与 token 已脱敏；公共 DNS 与常规 IP 无需处理。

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
