# AGENT.md

本仓库协作者与 AI 代理的速查手册。动手前先读完，重点是 [§3 架构红线](#3-架构红线不可违背) 与 [§6 界面约定](#6-界面约定luci--webui)。

[1 定位](#1-项目定位) · [2 目录](#2-目录速查) · [3 红线](#3-架构红线不可违背) · [4 构建校验](#4-构建与静态校验) · [5 缓存戳](#5-版本与前端缓存ui-stamp) · [6 界面](#6-界面约定luci--webui) · [7 i18n](#7-i18n) · [8 真机](#8-真机验证) · [9 提交](#9-安全与提交规范) · [README](README.md) · [探针引擎](docs/PROBE_ENGINE.md)

---

## 1. 项目定位

单包 `.apk`（OpenWrt / ImmortalWrt 25.x 与 SNAPSHOT）/ `.ipk`（OpenWrt 23.05 / 24.10）交付三部分。`sing-box` **不在包内**（feed 依赖 `sing-box (>=1.15.0_alpha13)`，由包管理器安装升级）；本包只生成配置、接管数据面与提供界面。

| 组成 | 位置 | 技术栈 |
| --- | --- | --- |
| LuCI 四视图（`client` / `profiles` / `advanced` / `status`） | `luci-app-flclash/htdocs/luci-static/resources/` | LuCI Client-side MVC，纯 JS，无构建 |
| HTML5 WebUI（`:9098/flclash/`，13 页 SPA） | `luci-app-flclash/root/www/flclash/` | 原生 JS + CSS，无框架、无打包 |
| 后端 `flclash-api`（REST/WS、规则与 DNS 引擎、状态机、转换器、探针） | `flclash-api/src/` | Rust / Tokio + Axum + reqwest |

## 2. 目录速查

```text
luci-app-flclash/
  Makefile                       PKG_VERSION / PKG_RELEASE，postinst 跑 ui-stamp
  htdocs/luci-static/resources/
    flclash.css / flclash.js     共用样式 + rpcd/ubus 封装
    flclash/compat.js            FLCLASH_UI_VERSION 与缓存戳注入
    view/flclash/*.js            四视图
  po/zh_Hans/flclash.po          中文翻译（模板 po/templates/flclash.pot）
  root/
    etc/config/flclash           7 个 UCI section（main / probe / proxy / dns / api / webui / update）
    etc/init.d/flclash           procd 三实例（core / api / converge）
    etc/uci-defaults/luci-flclash 首次安装默认值与旧键迁移（发新版改默认值时须在此加迁移）
    usr/libexec/flclash/         除 ui-stamp 外均为转发到 flclash-api 的 shim
    usr/share/rpcd/ucode/        luci.flclash（读取 /var/run/flclash/api.listen 寻址 API）
    www/flclash/                 WebUI SPA
flclash-api/src/
  main.rs / api.rs / ctrl.rs / ws.rs   HTTP/WS 路由、鉴权、控制器客户端
  rules.rs / preflight.rs        nft / fw4 / 状态机 / converge / 预检
  dnsengine/                     内置 Rust/Tokio DNS 引擎（mod / upstream / cache / rules / wire / audit）
  convert.rs / singbox.rs        Clash YAML → sing-box JSON
  probe/                         原生异步探针（engine / kernel / net / node / types）
  mixin.rs / profiles.rs / config.rs / backup.rs / update.rs / uci.rs / diagnostics.rs
tools/po2lmo.py                  仓库根目录工具：纯 Python 跨平台 .po → .lmo
test/dns-handooff.sh             DNS 接管测试
.github/workflows/build-apk.yml  CI：交叉编译 + rust-tests + 10 组 SDK 打包发布
```

## 3. 架构红线（不可违背）

1. **仅支持 `sing-box`**：已彻底移除 `mihomo`，不要恢复内核切换、`core_type` / `core_mode` 或 Clash `.dat` / `.metadb`。
2. **Fake-IP 禁用 & TUN `stack` 移除**：内核 DNS 固定 `redir-host`；`singbox.rs` 不输出 `tun.stack`（1.15+ 内置协议栈）。
3. **直连 DNS 上游必须带 `detour: "DIRECT"`**：国内 DoH/DoT 与 bootstrap / direct-nameserver 必须走直连出口以携带 `route.default_mark`，否则被 `OUTPUT` 重定向回 `:7893` 形成回环超时。sing-box 对 `dns-foreign-*` 的 `evaluate` 超时（当前 `1500ms`）须小于引擎外层 `dns.timeout_ms`（默认 `1800ms`），让内核自身回退在预算内完成。
4. **敏感文件权限 `0600`**：`config.yaml`、`singbox.json`、`api.secret`、`jump.tokens` 一律 `0600`（`umask 077`）；`api.secret` 只存 `/etc/flclash/api.secret`，绝不写回 UCI。
5. **版本同步**（CI 在盖章前强校验 `PKG_VERSION == FLCLASH_UI_VERSION`）：
   - `luci-app-flclash/Makefile`（`PKG_VERSION`）
   - `flclash-api/Cargo.toml`（`version`）与 `Cargo.lock`（`flclash-api` 条目）
   - `luci-app-flclash/htdocs/luci-static/resources/flclash/compat.js`（`FLCLASH_UI_VERSION`，源码中保持纯版本号如 `'2.2.24'`）
   - 同步 `README.md` 的 `version-x.y.z` 徽章文本（注意：设备端 `postinst` 运行 `ui-stamp` 会把设备上的 `FLCLASH_UI_VERSION` 改写为内容戳，属预期行为，不要因此把仓库文件改成戳格式）。
6. **DNS 上游、缓存与规则源**：
   - DoT 复用持久 TLS 连接池（每 key 最多 4 条、空闲 25s 回收，断连自动重建重试），不要退回每次新建 TLS。
   - 国内组保留 `bootstrap` / `fallbacks` 兜底；国外组**不得追加国内明文 UDP 兜底**（否则污染结果会被打上「代理」标签）。
   - 缓存新鲜 TTL 与防陈旧窗口各自封顶 120s（`CACHE_TTL_CAP`），不要在 `store_for` 里再用 `CAP - ttl` 把防陈旧窗口挤成 0。
   - 在线规则源下载带 `User-Agent`；直连失败后等本地 mixed 端口就绪再经代理最多重试 3 次，对外错误摘要保持中文短句。
7. **流式采样与密钥卫生**：`loops.rs` 的 `/traffic`、`/logs` 用进程内 `reqwest` 流式响应并强制 `.no_proxy()`（procd 注入 `HTTP_PROXY` / `HTTPS_PROXY` 供订阅下载），Secret 只在内存传递；不得恢复 `curl -K <临时文件>` 或密钥落盘。`webui.wan_access=0` 时 `flclash-api` 只绑定 LAN 地址（写入 `/var/run/flclash/api.listen`，通常为 `host:port`），LuCI 经 rpcd 读取该文件寻址，**不要假设后端一定监听 `127.0.0.1`**。

## 4. 构建与静态校验

- **跨架构正式包必须走 GitHub Actions CI**（`build-apk.yml`），不要本地自建交叉工具链出正式包。推送触发 `paths` 仅含 `luci-app-flclash/**`、`flclash-api/**`、`scripts/**` 与该 workflow 文件；**只改根目录文档（`README.md` / `AGENT.md` / `docs/`）不会触发构建或发版**。
- CI 使用 Node 24 原生 actions：`actions/checkout@v7`、`actions/upload-artifact@v7`、`actions/download-artifact@v8`；升级或新增 action 时禁止引入 Node 20 版本。
- 提交前在 Linux（或 WSL）下运行：

```sh
for f in luci-app-flclash/htdocs/luci-static/resources/flclash.js \
         luci-app-flclash/htdocs/luci-static/resources/flclash/compat.js \
         luci-app-flclash/htdocs/luci-static/resources/view/flclash/*.js \
         luci-app-flclash/root/www/flclash/js/*.js \
         luci-app-flclash/root/www/flclash/js/views/*.js; do node --check "$f"; done
sh -n luci-app-flclash/root/etc/init.d/flclash
sh -n luci-app-flclash/root/etc/uci-defaults/luci-flclash
sh -n luci-app-flclash/root/usr/libexec/flclash/ui-stamp
cargo check --locked --manifest-path flclash-api/Cargo.toml
cargo test --locked --manifest-path flclash-api/Cargo.toml
```

- `flclash-api` 是 bin crate（无 `--lib`），`cargo test` 直接跑全量测试。Rust 检查须在 Linux/WSL 下跑（依赖 Unix libc / 权限 API，Windows 原生主机无法直接测试）。
- CSS 无构建步骤：确认花括号平衡、分号与 CSS 变量已定义；新增 WebUI 样式注意优先级覆盖旧的组合选择器（如 `.table-wrap.is-scrollable.xxx`）。
- 改动 `singbox.rs` / `convert.rs` / `dnsengine/` 后关注 CI `rust-tests`：它会下载真实 sing-box 执行 `sing-box check` 与 `.srs` 编译校验。

## 5. 版本与前端缓存（`ui-stamp`）

`postinst` 调用 `/usr/libexec/flclash/ui-stamp "$PKG_VERSION" "$PKG_RELEASE"`（用法：`ui-stamp [version] [release]`，缺省 `dev 0`）：

- **内容哈希 `sum`**：对 4 个 LuCI 视图、`flclash.css`、`flclash.js`、归一化版本行后的 `compat.js` 及 WebUI 全部 `.js`/`.css`（排序拼接）取 md5 前 8 位。**刻意排除 `index.html`**（含占位符 `__FLCLASH_VER__`，参与哈希会导致每次运行结果漂移）。
- **两种标签格式**：
  - `stamp = <ver>-r<rel>-<sum>`（如 `2.2.24-r1-f564df19`）：写入 `index.html` 的 `__FLCLASH_VER__` 与 LuCI 视图内 `flclash.css?v=`。
  - `tag = <ver>_r<rel>_<sum>`（`.` 全部替换为 `_`，因 LuCI 把模块名里的 `.` 当路径分隔符）：写入设备 `compat.js` 的 `FLCLASH_UI_VERSION`、生成 `<view>_<tag>.js` 副本并改写 `luci-app-flclash.json` 菜单 path，同时清理旧版本副本和 `/tmp/luci-indexcache.*`。
- **缓存戳靠内容哈希，不靠手改版本号**：同版本热修复内容变了 `sum` 就会变；发新功能版本时才按语义升 `PKG_VERSION`。
- 手工拷文件到路由器调试后，执行 `/usr/libexec/flclash/ui-stamp <PKG_VERSION> <PKG_RELEASE>`（或先看仓库 Makefile 填当前版本）刷新戳，并用未盖章的 `index.html` 重跑一遍确保替换干净。WebUI 静态资源由后端以 `Cache-Control: no-store` 提供。

## 6. 界面约定（LuCI + WebUI）

**通用（LuCI 与 WebUI）**

- 长字符串（DNS / 订阅 URL、节点名、错误信息）一律 `overflow-wrap: anywhere` + `word-break: break-word`，禁止在正文容器 `white-space: nowrap`；按钮加 `flex: 0 0 auto` 防挤压。表格窄屏允许容器内 `overflow-x: auto` 横向滚动，但不允许横向溢出整页。
- 断点：
  - LuCI：`760px` / `420px`（并注意主题 Vantage 自带 `900px` 表格响应式规则）。
  - WebUI：主手机断点 `≤620px`，平板区间 `621–860px` / `≤859px`，另有 `≤560px`、`≤380px`、`≤345px` 小屏细化断点与 `1180px` 宽屏网格断点。改完至少在 `360–390px` 与 `1280px+` 视口实测。
- **滚动不截留页面（硬约束）**：
  - 内层滚动容器必须 `overscroll-behavior: auto`，禁止随手 `overscroll-behavior: contain` 造成滚轮/触屏到顶到底后页面卡死。仪表盘等普通卡片**不要**套 `.is-scrollable` 限高内滚，让卡片随整页自然滚动。
  - 手机端（`≤620px`）长数据表优先「首屏渲染一部分（如 60 行）+『显示更多』按钮」，`overflow: visible; max-height: none`，不要用 `56vh` 内滚框吞触屏手势。
- 配色圆角用 CSS 变量（WebUI 主题切换根属性为 `data-theme`：`light` / `dark` / `auto` 解析后的调色板，兼容三种主题，不要写死白底黑字）。

**LuCI 专属契约**

- 样式写入 `flclash.css`，选择器锚定 `#cbi-flclash` 或视图根 class（`.flclash-client` / `.flclash-profiles` / `.flclash-status`）或 `body.flclash-*-active`；颜色/圆角用主题变量（`var(--primary)`、`var(--radius-card)`），禁止硬编码主题色值。
- 错误与长 URL 按中文短句逐行展示，不铺原始多层错误链；机场 DoH 用独立区块逐条展示，动态 DNS 列表新增行用占位输入框。

**LuCI 视图踩坑契约（保留，勿删改约束本意）**

- `client.js`（`.flclash-client`）：**禁止包裹或移动 `.cbi-value` 的原生直接子节点**（`label.cbi-value-title` 与 `.cbi-value-field` 必须保持相邻兄弟），否则 Vantage `.cbi-value > .cbi-value-title + .cbi-value-field > .cbi-value-description` 失效、`ⓘ` 不再生成；`markFormRows` 只加 `flc-row` / `flc-switch-row` class，由 CSS grid 排布。开关行用 `display: contents !important`，`.vt-help` 固定在标题列。状态概览卡 `createServiceStrip` 只建一次骨架，5 秒轮询调用 `update(s)` 改文本/class，不重建 DOM；底部 `.flc-bottom-spacer` 防 sticky 保存栏遮挡末行。
- `profiles.js`（`.flclash-profiles`）：订阅用 `article.flp-card` 卡片列表，不用宽表格；移动端按钮行固定单行等高（`display: flex` + `flex: 1 1 0` + `height: 34px`），**不要用 `repeat(auto-fit, minmax(...))` 网格**（触发高度缓存残留导致大片空白）。顶部当前订阅 `.flp-active-card` 只改本地选中项（`activeDirty`），点击应用才切订阅，轮询不得覆盖未提交选择；后端中文相对时间需转 `_()` 词条。
- `advanced.js`（`.flclash-client.flclash-advanced`）：`form.TabbedSection` 非激活页签与部分 `SectionValue` 在 `m.render()` 后懒挂载或重建 `.cbi-value`，`markFormRows` 与 `insertGroupHeading` 必须**幂等**（标题用 `data-flc-head-for` 判重），由 `MutationObserver`（防抖 60ms）+ 初始延时驱动。页签切换隐藏 `.cbi-page-actions`（混入配置 index 2、快照备份 index 4）须在 `ul.cbi-tabmenu` 上用**捕获阶段** `click` 监听并配合 `li` class 的 observer，离开视图在 `cleanup` 中移除监听/observer/定时器。多列数据表放 `.fla-scroll-table` 并强制 `table` / `table-row` / `table-cell`（`!important`），避免 Vantage `≤900px` 把表格拆成纵向卡片。
- `status.js`（`.flclash-status` + `body.flclash-status-active`）：连通性行固定三列单行网格；体检 `.flclash-health` 必须显式 `display: grid`；徽标定宽对齐。`<details>` 陷阱：`.flclash-kv { display: grid }` 优先级高于 UA 隐藏规则，须补 `.flclash-status details:not([open]) > *:not(summary) { display: none !important; }`。离开页面的 body class 由视图 `cleanup` 清理。
- **跨订阅选节点**：`/proxies/select` 的 `group` 可留空或过期，`resolve_selector` 自动回退到包含目标节点的 selector；前端必须先 `applyProfile`（等待 `taskId`）再 `selectProxy`。全局 mixin 缺失出口规则只在 `apply_mixin_for_switch` 时剔除（不写回文件），订阅自身规则仍严格校验。手动节点下拉数据源 `/node-catalog`，按订阅 `<optgroup>` 分组，轮询按 `(profileId, name)` 保留未提交选中项。

**WebUI 专属约定**

- 5 个主路由 `dashboard` / `proxies` / `profiles` / `requests` / `tools`，8 个工具子路由 `dns` / `dnsEngine` / `logs` / `rules` / `settings` / `backup` / `mixin` / `acl` 归属工具页高亮（`app.js` 的 `tools` 父级映射是有意设计，不要改成无高亮）。
- 无框架字符串模板 + 原生 DOM：渲染后重新绑定动态节点事件（新增根节点自身若有 `data-go` 跳转属性，注意同时绑定到根节点本身而不仅是后代）；DNS 引擎页轮询只更新变化字段，长列表缓存渲染结果。并行卡片网格注意底边等高，不要留高度参差。

## 7. i18n

- LuCI 英文文案用 `_()` 包裹，同步更新 `luci-app-flclash/po/zh_Hans/flclash.po`（模板 `po/templates/flclash.pot`）并重编提交预编译 `.lmo`。SDK `Build/Compile` 只在宿主存在 `po2lmo` 时重编，否则直接打包仓库内预编译的 `.lmo`（因此**改 `.po` 必须同步提交新 `.lmo`**）。在仓库根目录执行：

```sh
python3 tools/po2lmo.py \
  luci-app-flclash/po/zh_Hans/flclash.po \
  luci-app-flclash/root/usr/lib/lua/luci/i18n/flclash.zh-cn.lmo
```

- 统一用英文作 `msgid`、中文放 `msgstr`，避免中文 `msgid` 在英文界面原样显示。改 `.lmo` 后重启 `rpcd` 并清 `/tmp/luci-indexcache.*`。
- **`.lmo` 哈希硬约束**：必须使用精确版 `sfh_hash`（`init = 字节长度`，`rem == 3` 含 `hash ^= (signed char)b[2] << 18` 与 `hash += hash>>11`，随后 6 步 avalanche）配合运行时 `lmo_canon_hash`（折叠连续 ASCII 空白），`tools/po2lmo.py` 已实现；自写哈希漏任何一步都会让 `len % 4 == 3` 的词条大面积显示英文。
- **跨插件 `.lmo` 共目录合并冲突**：通用短词可能被其他插件抢译（如 `Connectivity` 被译成「通断」）。卡片标题/表头用带上下文的特定 msgid（如 `Network connectivity`、`Environment health`），避免复用 `Connectivity` / `Environment`。

## 8. 真机验证

1. 从 Release 下载对应架构与格式的包，核对 Release 内 `sha256sums.txt`。
2. 安装并重启（按固件二选一）：

```sh
# OpenWrt / ImmortalWrt 25.x（APK）
apk add --allow-untrusted /tmp/luci-app-flclash_*.apk

# OpenWrt 23.05 / 24.10（IPK）
opkg install --force-reinstall /tmp/luci-app-flclash_*.ipk
```

3. 重启 `/etc/init.d/flclash restart` 后注意：**重启 sing-box 会瞬断经本机代理转发的 FRP / SSH 隧道**，远程连接断开属正常现象，等待数秒后用全新 SSH 连接重试核对 `apk info luci-app-flclash`（或 `opkg status`）与 `/status` 的 `apiVersion`、`running`。启动后前 ~35 秒 `converge.sh` 可能多次平滑重载 dnsmasq 并刷新配置缓存，做 DNS 冷/热基准测试须等系统收敛稳定后再测，冷基线使用从未查过的全新域名。
4. 浏览器强刷后验证 LuCI 与 WebUI（手机 ≈390px 与桌面 ≥1280px 两档），结束后清理临时日志与测试缓存，复查日志无持续报错。

常用排查命令：

| 目标 | 命令 |
| --- | --- |
| 运行日志 | `logread \| grep -E 'flclash\|sing-box\|dnsmasq' \| tail -n 80` |
| 防火墙 | `nft list table inet flclash` · `nft list chain inet fw4 input` |
| 环境预检 | `flclash-api --rules preflight` |
| DNS 引擎状态/清缓存 | `API="http://$(cat /var/run/flclash/api.listen)/flclash/api"`、`SEC="$(cat /etc/flclash/api.secret)"`，然后 `curl -s -H "X-FlClash-Secret: $SEC" "$API/dns/engine"`，清缓存用 `-X POST` 请求 `"$API/dns/engine/flush"` |
| 重载 DNS | 优先 `killall -HUP dnsmasq`；仅进程缺失时 `/etc/init.d/dnsmasq start`，避免测试期间 DNS 中断 |

## 9. 安全与提交规范

- **严禁入库**：`api.secret`、WebUI 登录密钥、订阅 URL token、SSH/GitHub 密码或 PAT 及任何私有凭证（CI 有独立 `gitleaks.yml` 扫描）。
- **日志与快照脱敏**：贴日志或回放 mock 数据前脱敏机场私有 DNS（`airport_proxy_dns` 等含私有路径 token 的 DoH URL）、机场/节点域名与 IP、订阅 token、密码与设备序列号；公共 DNS（`dot.pub`、`223.5.5.5`、`119.29.29.29`、`1.1.1.1`）与常规公网 IP 保持可读；不得为图省事全局关闭 TLS 证书校验。带私有配置的实机快照放在仓库外目录，不提交进 git。
- **Git 与 CI**：不要把 PAT 写进 `git remote set-url` 持久化，推送用临时 credential/http header 后清理；保持仓库内 action 版本为 Node 24 原生（`checkout@v7` 等）。
- **提交规范**：前缀 `feat:` / `fix:` / `ui:` / `style:` / `chore:` / `docs:`，一次提交聚焦一件事；保留解释「为什么不能删」的历史踩坑注释；UI 改动附手机（≈390px）与桌面（≥1280px）截图供用户核对。
