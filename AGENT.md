# AGENT.md

给在本仓库工作的 AI 代理与协作者的速查手册。动手前先读完，重点看 [§3 架构红线](#3-架构红线不可违背) 与 [§6 界面约定](#6-界面约定luci--webui)。

[1 定位](#1-项目定位) · [2 目录](#2-目录速查) · [3 红线](#3-架构红线不可违背) · [4 构建校验](#4-构建与静态校验) · [5 缓存戳](#5-版本与前端缓存ui-stamp) · [6 界面](#6-界面约定luci--webui) · [7 i18n](#7-i18n) · [8 真机](#8-真机验证) · [9 提交](#9-安全与提交规范) · [README](README.md) · [探针引擎](docs/PROBE_ENGINE.md)

---

## 1. 项目定位

单包 `.apk` / `.ipk` 交付三部分，`sing-box` **不在仓库内**（feed 依赖 `+sing-box >=1.15.0_alpha13`，由包管理器安装与升级）；本包只生成配置、接管数据面与提供界面。

| 组成 | 位置 | 技术栈 |
| --- | --- | --- |
| LuCI 四视图（`client` / `profiles` / `advanced` / `status`） | `luci-app-flclash/htdocs/luci-static/resources/` | LuCI Client-side MVC，纯 JS，无构建 |
| HTML5 WebUI（`:9098/flclash/`） | `luci-app-flclash/root/www/flclash/` | 原生 ES5/ES6 + CSS，无框架、无打包 |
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
  tools/po2lmo.py                纯 Python 跨平台 .po → .lmo
  root/
    etc/config/flclash           7 个 UCI section
    etc/init.d/flclash           procd 三实例（core / api / converge）
    etc/uci-defaults/luci-flclash 首次安装默认值与旧键迁移
    usr/libexec/flclash/         除 ui-stamp 外均为转发到 flclash-api 的 shim
    usr/share/rpcd/              ucode/luci.flclash + ACL
    www/flclash/                 WebUI SPA
flclash-api/src/
  main.rs / api.rs / ctrl.rs / ws.rs   HTTP/WS 路由、鉴权、控制器客户端
  rules.rs / preflight.rs        nft / fw4 / 状态机 / converge / 预检
  dnsengine/                     内置 Rust/Tokio DNS 引擎
  convert.rs / singbox.rs        Clash YAML → sing-box JSON
  mixin.rs / profiles.rs / config.rs / probe/ / backup.rs / update.rs / uci.rs / diagnostics.rs
test/dns-handooff.sh             DNS 接管测试
.github/workflows/build-apk.yml  CI：Rust 交叉编译 + rust-tests + SDK 打包发布
```

## 3. 架构红线（不可违背）

1. **仅支持 `sing-box`**：已彻底移除 `mihomo`，不要恢复内核切换、`core_type`/`core_mode` 或 Clash `.dat`/`.metadb`。
2. **Fake-IP 禁用 & TUN `stack` 移除**：内核 DNS 固定 `redir-host`；`singbox.rs` 不输出 `tun.stack`（1.15+ 内置协议栈）。
3. **直连 DNS 上游必须带 `detour: "DIRECT"`**：国内 DoH/DoT 与 bootstrap/direct-nameserver 必须走直连出口以携带 `route.default_mark`，否则被 `OUTPUT` 重定向回 `:7893` 回环超时。
4. **敏感文件权限 `0600`**：`config.yaml`、`singbox.json`、`api.secret`、`jump.tokens` 一律 `0600`（`umask 077`）；`api.secret` 只存 `/etc/flclash/api.secret`，绝不写回 UCI。
5. **版本四处同步**（CI 强校验 `PKG_VERSION == FLCLASH_UI_VERSION`）：`luci-app-flclash/Makefile`（`PKG_VERSION`）、`flclash-api/Cargo.toml`（`version`）、`flclash-api/Cargo.lock`（`flclash-api` 包版本）、`luci-app-flclash/htdocs/luci-static/resources/flclash/compat.js`（`FLCLASH_UI_VERSION`），并同步 README 版本徽章。
6. **DNS 上游与规则源**：DoT 复用持久 TLS 连接池（每上游 key 最多 4 条、空闲 25 秒回收，过期/关闭自动重建重试），不要退回每次查询新建连接；在线规则源下载带 `User-Agent`，直连失败后等待 mixed 端口就绪再经代理最多重试 3 次，对外错误摘要保持中文短句。
7. **流式采样与密钥卫生**：`loops.rs` 的 `/traffic`、`/logs` 用进程内 `reqwest` 流式响应并强制 `.no_proxy()`（procd 注入 `HTTP_PROXY`/`HTTPS_PROXY` 供订阅下载），Secret 只在内存传递；不得恢复 `curl -K <临时文件>` 或密钥落盘。`webui.wan_access=0` 时绑定 LAN 地址而非 `0.0.0.0`，LuCI 仍经 rpcd 访问 `127.0.0.1:9098`。

## 4. 构建与静态校验

- 正式双架构产物（`aarch64-unknown-linux-musl`、`x86_64-unknown-linux-musl`）与 SDK 打包由 CI（`build-apk.yml`）完成；本地如需交叉编译 `ring`，限制并行度（如 `cargo build -j2`）。日常改动优先静态检查与主机单测。
- **提交前必跑**：

```sh
for f in luci-app-flclash/htdocs/luci-static/resources/flclash.js \
         luci-app-flclash/htdocs/luci-static/resources/flclash/compat.js \
         luci-app-flclash/htdocs/luci-static/resources/view/flclash/*.js \
         luci-app-flclash/root/www/flclash/js/*.js \
         luci-app-flclash/root/www/flclash/js/views/*.js; do node --check "$f"; done
sh -n luci-app-flclash/root/etc/init.d/flclash
sh -n luci-app-flclash/root/etc/uci-defaults/luci-flclash
sh -n luci-app-flclash/root/usr/libexec/flclash/ui-stamp
cargo check --manifest-path flclash-api/Cargo.toml
cargo test --manifest-path flclash-api/Cargo.toml --locked
```

- Rust 检查须在 Linux/WSL 下跑（`flclash-api` 使用 Unix libc/权限 API，Windows 主机无法直接测试）。
- CSS 无构建步骤：确认花括号平衡、分号与 CSS 变量已定义。
- 改动 `singbox.rs` / `convert.rs` / `dnsengine/` 后关注 CI `rust-tests`：它会拉取真实 `sing-box` 执行 `sing-box check` 与 `.srs` 编译校验。

## 5. 版本与前端缓存（`ui-stamp`）

- `postinst` 调用 `/usr/libexec/flclash/ui-stamp "$PKG_VERSION" "$PKG_RELEASE"`，对 4 个 LuCI 视图、`flclash.css`、`flclash.js`、`compat.js` 与 `/www/flclash/` 全部 `.js`/`.css` 计算 md5，生成 `版本_r版本_哈希` 标签并写入 `FLCLASH_UI_VERSION`、版本化副本、LuCI 菜单 path、`flclash.css?v=` 与 WebUI `__FLCLASH_VER__`。新增/删除 LuCI 视图须同步修改 `ui-stamp` 的 `VIEWS` 列表与菜单正则。
- **不要为刷前端缓存手动 bump 版本号**：内容变化则哈希自动变化；`PKG_RELEASE` 仅按发包语义调整。
- 手工拷文件到路由器调试后跑一次 `/usr/libexec/flclash/ui-stamp 2.2.20 1`（不传参默认 `dev-0`）即可刷新缓存。WebUI 由 `flclash-api` 以 `Cache-Control: no-store` 提供；LuCI 依赖内容戳与 `/tmp/luci-indexcache.*` 清理。

## 6. 界面约定（LuCI + WebUI）

**通用**

- LuCI 样式写入 `flclash.css`，选择器锚定 `#cbi-flclash`；颜色/圆角/间距统一用主题变量（`var(--primary)`、`var(--radius-card)`），禁止硬编码色值。
- 断点：LuCI `760px` / `420px`；WebUI `859` / `620` / `560` / `380`。改完在 `360–400px` 视口核验。
- 长字符串（DNS/订阅 URL、节点名、错误信息）一律 `overflow-wrap: anywhere` + `word-break: break-word`，禁止 `white-space: nowrap`；按钮加 `flex: 0 0 auto` 防挤压。
- 宽表放 `.table-wrap`（WebUI）或 `overflow-x: auto` 容器，低优先级列加 `c-opt`；手机端表单行标题在上、控件在下且占满整行。
- WebUI 无框架：字符串模板 + 原生 DOM，事件用 `ui.$` 绑定 `addEventListener`；DNS 引擎页轮询只更新变化字段，长列表缓存渲染结果。
- 错误与长 URL 按中文短句逐行展示，不铺原始多层错误链；机场 DoH 用独立区块逐条展示（不重复小标题），动态 DNS 列表新增行用占位输入框。

**LuCI 视图契约（踩坑保留）**

- `client.js`（`.flclash-client`）：**禁止包裹或移动 `.cbi-value` 的原生直接子节点**（`label.cbi-value-title` 与 `.cbi-value-field` 必须保持相邻兄弟），否则 Vantage `.cbi-value > .cbi-value-title + .cbi-value-field > .cbi-value-description` 失效、`ⓘ` 不再生成；`markFormRows` 只加 `flc-row` / `flc-switch-row` class，由 CSS grid 排布。开关行用 `display: contents !important`，`.vt-help` 固定在标题列。状态概览卡 `createServiceStrip` 只建一次骨架，5 秒轮询调用 `update(s)` 改文本/class，不重建 DOM；底部 `.flc-bottom-spacer` 防 sticky 保存栏遮挡末行。新增样式限定 `.flclash-client` 或 `body.flclash-client-active`。
- `profiles.js`（`.flclash-profiles`）：订阅用 `article.flp-card` 卡片列表，不用宽表格；移动端按钮行固定单行等高（`display: flex` + `flex: 1 1 0` + `height: 34px`），**不要用 `repeat(auto-fit, minmax(...))` 网格**（触发高度缓存残留导致大片空白）。顶部当前订阅 `.flp-active-card` 只改本地选中项（`activeDirty`），点击应用才切订阅，轮询不得覆盖未提交选择；后端中文相对时间需转 `_()` 词条。
- `advanced.js`（`.flclash-client.flclash-advanced`）：`form.TabbedSection` 非激活页签与部分 `SectionValue` 在 `m.render()` 后懒挂载或重建 `.cbi-value`，`markFormRows` 与 `insertGroupHeading` 必须**幂等**（标题用 `data-flc-head-for` 判重），由 `MutationObserver`（防抖 60ms）+ 初始延时驱动。页签切换隐藏 `.cbi-page-actions`（混入配置 index 2、快照备份 index 4）须在 `ul.cbi-tabmenu` 上用**捕获阶段** `click` 监听并配合 `li` class 的 observer，离开视图在 `cleanup` 中移除监听/observer/定时器。多列数据表放 `.fla-scroll-table` 并强制 `table` / `table-row` / `table-cell`（`!important`），避免 Vantage `≤900px` 把表格拆成纵向卡片。
- `status.js`（`.flclash-status` + `body.flclash-status-active`）：连通性行固定三列单行网格；体检 `.flclash-health` 必须显式 `display: grid`；徽标定宽对齐。`<details>` 陷阱：`.flclash-kv { display: grid }` 优先级高于 UA 隐藏规则，须补 `.flclash-status details:not([open]) > *:not(summary) { display: none !important; }`。离开页面的 body class 由视图 `cleanup` 清理。
- **跨订阅选节点**：`/proxies/select` 的 `group` 可留空或过期，`resolve_selector` 自动回退到包含目标节点的 selector；前端必须先 `applyProfile`（等待 `taskId`）再 `selectProxy`。全局 mixin 缺失出口规则只在 `apply_mixin_for_switch` 时剔除（不写回文件），订阅自身规则仍严格校验。手动节点下拉数据源 `/node-catalog`，按订阅 `<optgroup>` 分组，轮询按 `(profileId, name)` 保留未提交选中项。

## 7. i18n

- LuCI 英文文案用 `_()` 包裹，同步更新 `po/zh_Hans/flclash.po`（模板 `po/templates/flclash.pot`）并重编提交预编译 `.lmo`（CI 无 `po2lmo` 时直接打包仓库内 `.lmo`）：`python3 tools/po2lmo.py po/zh_Hans/flclash.po root/usr/lib/lua/luci/i18n/flclash.zh-cn.lmo`。改 `.lmo` 后重启 `rpcd` 并清 `/tmp/luci-indexcache.*`。
- 统一用英文作 `msgid`、中文放 `msgstr`，避免中文 `msgid` 在英文界面原样显示。
- **`.lmo` 哈希硬约束**：必须使用精确版 `sfh_hash`（`init = 字节长度`，`rem == 3` 含 `hash ^= (signed char)b[2] << 18` 与 `hash += hash>>11`，随后 6 步 avalanche）配合运行时 `lmo_canon_hash`（折叠连续 ASCII 空白），`tools/po2lmo.py` 已实现；自写哈希漏任何一步都会让 `len % 4 == 3` 的词条大面积显示英文。
- **跨插件 `.lmo` 共目录合并冲突**：通用短词可能被其他插件抢译（如 `Connectivity` 被译成「通断」）。卡片标题/表头用带上下文的特定 msgid（如 `Network connectivity`、`Environment health`），避免复用 `Connectivity` / `Environment`。

## 8. 真机验证

1. 从 Release 下载对应架构与格式的包，核对 `sha256sums.txt`。
2. 安装并重启：`apk add --allow-untrusted --force-overwrite /tmp/luci-app-flclash_*.apk`（同版本重装需 `--force-overwrite`）；`/etc/init.d/flclash restart`。
3. 浏览器强刷后验证 LuCI 与 WebUI，结束后清理临时日志与 DNS 缓存，复查日志无持续报错。

常用排查：

| 目标 | 命令 |
| --- | --- |
| 运行日志 | `logread \| grep -E "flclash\|sing-box\|dnsmasq"` |
| 防火墙 | `nft list chain inet fw4 input` · `nft list table inet flclash` |
| 环境预检 | `flclash-api --rules preflight` |
| DNS 引擎 | `SECRET="$(cat /etc/flclash/api.secret)"` 后带 `Authorization: Bearer $SECRET` 请求 `http://127.0.0.1:9098/flclash/api/dns/engine`（`/flush`、`/rules/update`） |
| 重载 DNS | 优先 `killall -HUP dnsmasq`；仅进程缺失时 `/etc/init.d/dnsmasq start`，避免 SSH 会话结束时断网 |

## 9. 安全与提交规范

- **严禁入库**：`api.secret`、WebUI 登录密钥、订阅 URL token 及任何私有凭证（CI 配 `gitleaks` 检查）。
- **日志脱敏**：贴日志前脱敏机场私有 DNS、机场/节点域名与 IP、订阅 token、节点密码与设备序列号；公共 DNS（`dot.pub`、`223.5.5.5`、`1.1.1.1`）与常规公网 IP 保持可读；不得为图省事关闭 TLS 证书校验。
- **提交规范**：前缀 `feat:` / `fix:` / `ui:` / `style:` / `chore:` / `docs:`，一次提交只做一件事；保留解释「为什么不能删」的历史注释；UI 改动建议附手机（≈390px）与桌面（≥1280px）截图。
