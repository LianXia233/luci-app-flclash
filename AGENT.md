# AGENT.md

给在本仓库里工作的 AI 代理与协作者的速查手册。动手前先读完，能避开绝大部分返工与真机坑。

| 速查 | | | |
| --- | --- | --- | --- |
| [1. 项目定位](#1-项目定位) | [2. 目录速查](#2-目录速查) | [3. 架构红线](#3-架构红线不可违背) | [4. 构建与静态校验](#4-构建与静态校验) |
| [5. 版本与前端缓存](#5-版本与前端缓存ui-stamp) | [6. 界面约定](#6-界面约定luci--webui) | [7. i18n](#7-i18n) | [8. 真机验证](#8-真机验证) |
| [9. 安全与提交规范](#9-安全与提交规范) | [README](README.md) | [探针引擎](docs/PROBE_ENGINE.md) | |

---

## 1. 项目定位

FlClash 的 OpenWrt / ImmortalWrt 移植，**单个包（`.apk` / `.ipk`）**同时交付三部分：

| 组成 | 位置 | 技术栈 |
| --- | --- | --- |
| LuCI 原生四视图（`client` / `profiles` / `advanced` / `status`） | `luci-app-flclash/htdocs/luci-static/resources/` | 纯 JS（LuCI Client-side MVC，无构建步骤） |
| HTML5 WebUI（`:9098/flclash/`） | `luci-app-flclash/root/www/flclash/` | 原生 ES5/ES6 + CSS，无框架、无打包 |
| 后端 `flclash-api`（REST/WS、规则与 DNS 引擎、状态机、转换器、探针） | `flclash-api/src/` | Rust / Tokio + Axum + reqwest（进程内流式采样） |

`sing-box` **不在本仓库内**，它是 feed 依赖 `+sing-box (>=1.15.0_alpha13)`。本包只负责生成配置、接管数据面与提供界面。

## 2. 目录速查

```text
luci-app-flclash/
  Makefile                       PKG_VERSION / PKG_RELEASE 与打包钩子（postinst 跑 ui-stamp）
  htdocs/luci-static/resources/
    flclash.css                  所有 LuCI 视图共用样式（§6 约定都在这里）
    flclash.js                   LuCI rpcd/ubus 封装与通用 UI 辅助
    flclash/compat.js            FLCLASH_UI_VERSION 与资源缓存戳注入
    view/flclash/*.js            四视图：client / profiles / advanced / status
  po/zh_Hans/flclash.po          中文翻译源（po/templates/flclash.pot 为模板）
  tools/po2lmo.py                纯 Python 跨平台 .po → .lmo 编译器（与官方 po2lmo 格式和 lmo_canon_hash 一致）
  root/
    etc/config/flclash           7 个 UCI section：main / probe / proxy / dns / api / webui / update
    etc/init.d/flclash           procd 统一服务脚本（core / api / converge 三实例）
    etc/uci-defaults/luci-flclash 首次安装默认值与旧版本键迁移
    lib/upgrade/keep.d/luci-app-flclash sysupgrade 保留清单
    usr/libexec/flclash/         除 ui-stamp 外，其余为转发到 flclash-api 的兼容 shim
    usr/share/rpcd/              ucode/luci.flclash 桥接与 acl.d/luci-app-flclash.json
    www/flclash/                 HTML5 WebUI SPA（index.html + css/*.css + js/views/*.js）

flclash-api/src/
  main.rs                        HTTP/WS 路由、鉴权、CLI 入口（--rules / --geo-update / --singbox-convert / --singbox-minimal）
  api.rs / ctrl.rs / ws.rs       HTTP 处理器、sing-box 控制器客户端、WebSocket 推送
  rules.rs / preflight.rs        nft / fw4 / 透明代理状态机、converge 自愈循环、环境预检
  dnsengine/                     内置 Rust/Tokio DNS 引擎（上游、缓存、规则、审计、wire）
  convert.rs / singbox.rs        Clash YAML 解析与 Clash → sing-box JSON 结构化转换
  mixin.rs                       mixin.yaml 深合并
  probe/                         异步节点测速与直连探针引擎
  profiles.rs / config.rs        订阅管理、配置校验与持久化
  backup.rs / update.rs / uci.rs / diagnostics.rs

test/dns-handooff.sh             DNS 接管与交接测试脚本
.github/workflows/build-apk.yml  CI：Rust 交叉编译 + rust-tests（含 sing-box check）+ SDK 打包发布
```

## 3. 架构红线（不可违背）

改动前先核对以下不变量，不要在无明确需求时破坏它们：

1. **仅支持 `sing-box`**：2.0 起已彻底移除 `mihomo`，不要恢复内核切换、`core_type`/`core_mode` 或 Clash `.dat`/`.metadb` 路径。
2. **Fake-IP 禁用 & TUN `stack` 移除**：内核 DNS 固定使用 `redir-host`；`singbox.rs` 不输出 `tun.stack`（1.15+ 使用内置协议栈）。
3. **直连 DNS 上游必须带 `detour: "DIRECT"`**：国内 DoH/DoT 与 bootstrap/direct-nameserver 必须走直连出口以携带 `route.default_mark`，否则会被路由器 `OUTPUT` 链重定向回 `:7893` 造成回环超时。
4. **敏感文件权限 `0600`**：`config.yaml`、`singbox.json`、`api.secret`、`jump.tokens` 一律 `0600`（`umask 077`）；`api.secret` 只存 `/etc/flclash/api.secret`，绝不写回 UCI。
5. **版本四处同步**：修改版本号时，以下四处必须保持一致（CI 会强校验 `PKG_VERSION == FLCLASH_UI_VERSION`）：
   - `luci-app-flclash/Makefile`（`PKG_VERSION`）
   - `flclash-api/Cargo.toml`（`version`）
   - `flclash-api/Cargo.lock`（`flclash-api` 包版本）
   - `luci-app-flclash/htdocs/luci-static/resources/flclash/compat.js`（`FLCLASH_UI_VERSION`）
6. **DNS 上游与规则源策略**：DoT 上游复用持久 TLS 连接池（每上游 key 最多 4 条、空闲 25 秒回收，连接过期/被关闭自动重建重试），改动上游连接逻辑时不要退回“每次查询新建连接”。在线规则源下载必须带 `User-Agent`；直连失败时等待本地 mixed 端口就绪后经代理最多重试 3 次；对外错误摘要保持中文短句，不暴露完整英文错误链。
7. **控制器流式采样与密钥卫生**：`loops.rs` 的 `/traffic`、`/logs` 采样走进程内 `reqwest` 流式响应，必须 `.no_proxy()`（procd 注入 `HTTP_PROXY`/`HTTPS_PROXY` 供订阅下载）且 Bearer Secret 只在内存传递；不得恢复 `curl -K <临时文件>` 与 0600 密钥落盘。`webui.wan_access=0` 时 `init.d/flclash` 绑定 LAN 地址而非 `0.0.0.0`，LuCI 仍经 rpcd 访问 `127.0.0.1:9098`。

## 4. 构建与静态校验

- **本地编译与资源控制**：正式双架构产物（`aarch64-unknown-linux-musl`、`x86_64-unknown-linux-musl`）与 SDK 打包由 CI（`build-apk.yml`）完成。本地如需交叉编译 Rust（WSL/Linux 下依赖 `aarch64-linux-gnu-gcc` 或 `musl-gcc` 编 `ring`），请限制并行度（如 `cargo build -j2`）避免占满主机资源；日常改动优先在本地跑静态检查与主机单测。
- **提交前必跑**：

```sh
# JS 语法检查
node --check luci-app-flclash/htdocs/luci-static/resources/flclash.js
node --check luci-app-flclash/htdocs/luci-static/resources/flclash/compat.js
node --check luci-app-flclash/htdocs/luci-static/resources/view/flclash/*.js
node --check luci-app-flclash/root/www/flclash/js/*.js
node --check luci-app-flclash/root/www/flclash/js/views/*.js

# Shell 脚本语法检查
sh -n luci-app-flclash/root/etc/init.d/flclash
sh -n luci-app-flclash/root/etc/uci-defaults/luci-flclash
sh -n luci-app-flclash/root/usr/libexec/flclash/ui-stamp

# Rust 检查与测试（须在 Linux/WSL 下运行；flclash-api 使用 Unix libc/权限 API，不能直接在 Windows 主机编译测试）
cargo check --manifest-path flclash-api/Cargo.toml
cargo test --manifest-path flclash-api/Cargo.toml --locked
```

- **CSS 校验**：无构建步骤，修改后确认花括号平衡、分号未遗漏、未引入未定义 CSS 变量。
- **转换器回归**：改动 `flclash-api/src/singbox.rs`、`convert.rs` 或 `dnsengine/` 后，必须关注 CI 的 `rust-tests` 作业——它会拉取真实 `sing-box` 二进制（`SINGBOX_BIN`）执行 `sing-box check` 与 `.srs` 编译校验。

## 5. 版本与前端缓存（`ui-stamp`）

- `postinst` 会调用 `/usr/libexec/flclash/ui-stamp "$(PKG_VERSION)" "$(PKG_RELEASE)"`，对所有前端资源（4 个 LuCI 视图、`flclash.css`、`flclash.js`、`compat.js` 以及 `/www/flclash/` 下全部 `.js`/`.css`）计算 md5，生成 `版本_r版本_哈希` 标签。新增/删除 LuCI 视图时须同步修改 `ui-stamp` 的 `VIEWS` 列表与菜单正则。
- 该标签自动写入 `compat.js` 的 `FLCLASH_UI_VERSION`、版本化副本文件名、LuCI 菜单 `path`、`flclash.css?v=` 及 WebUI 的 `__FLCLASH_VER__` 占位符。
- **不要为了刷前端缓存而手动 bump 版本号**：内容变化则哈希自动变化；`PKG_RELEASE` 仅按发包语义调整。
- 手工拷贝前端文件到路由器调试后，执行一次即可刷新缓存（幂等）：

```sh
/usr/libexec/flclash/ui-stamp 2.2.1 2   # 不传参数默认 dev-0
```

- WebUI（`:9098/flclash/`）由 `flclash-api` 以 `Cache-Control: no-store` 提供，强刷即可；LuCI 由 `uhttpd` 提供，依赖上述内容戳失效与 `/tmp/luci-indexcache.*` 清理。

## 6. 界面约定（LuCI + WebUI）

以下均为真机踩坑总结，新增或修改页面时直接沿用：

- **样式作用域**：LuCI 样式写进 `flclash.css`，选择器优先锚定 `#cbi-flclash`（`form.Map` 容器 id），避免污染其他 LuCI 页面。
- **响应式断点**：LuCI 使用 `@media (max-width: 760px)` / `420px`；WebUI 使用 `859` / `620` / `560` / `380`。改完优先在 `360–400px` 手机视口核验。
- **长字符串必须折行**：DNS/订阅 URL、节点名、错误信息均可能无空格，一律使用 `overflow-wrap: anywhere` + `word-break: break-word`，禁止 `white-space: nowrap`。
- **宽表处理**：放进 `.table-wrap`（WebUI）或 `overflow-x: auto` 容器；低优先级列加 `c-opt`（WebUI ≤560px 自动隐藏），避免窄屏挤压成省略号。
- **按钮防挤压**：设置 `flex: 0 0 auto` + `white-space: nowrap`，防止手机端文字折行把胶囊按钮压成圆点。
- **表单行**：手机端统一标题在上、控件在下且占满整行（沿用 `#cbi-flclash .cbi-value` 结构）。
- **主题变量**：颜色、圆角、间距统一使用主题变量（如 `var(--primary)`、`var(--radius-card)`），禁止硬编码色值以兼容亮暗主题。
- **WebUI 无框架**：使用字符串模板 + 原生 DOM，事件通过 `ui.$` 绑定 `addEventListener`，不要引入第三方前端库。
- **DNS 分区展示**：机场下发的 `proxy-server-nameserver` 用独立区块逐条展示（状态徽标 + 完整 URL），不要再重复输出 `Proxy-server-nameserver` 小标题；动态 DNS 列表新增行用占位输入框，不要预填看起来像已生效配置的值。
- **错误与长 URL**：DNS 规则更新失败等错误在 LuCI/WebUI 中按中文短句逐行展示并留出行距，不直接铺原始多层错误链；长 URL 使用 `overflow-wrap: anywhere` 自然折行，避免在 `dns-` 等片段中间生硬截断或撑破 label。
- **手动节点选择器**：LuCI 客户端设置里的手动指定节点保持单行（节点下拉 + 应用按钮）结构，下拉与按钮等宽对齐、底部单独一行状态提示（含当前所属订阅标签）；不恢复策略组或订阅源前置选择。数据源来自 `/node-catalog`，按订阅 `<optgroup>` 区分归属，轮询刷新须按 `(profileId, name)` 保留用户未提交的选中项，不抢下拉框。
- **客户端设置页排版契约**（`client.js` + `.flclash-client` 作用域）：
  - 新增样式一律限定在 `.flclash-client` 或 `body.flclash-client-active`（离开视图时移除），避免污染共用 `flclash.css` 的其他视图。
  - **禁止包裹或移动 `.cbi-value` 的原生直接子节点**（`label.cbi-value-title` 与 `.cbi-value-field` 必须保持相邻兄弟），否则 Vantage `menu-vantage.js` 的 `.cbi-value > .cbi-value-title + .cbi-value-field > .cbi-value-description` 选择器失效、`ⓘ`（`.vt-help`）按钮不再生成。`markFormRows` 只添加 `flc-row` / `flc-switch-row` class，由 CSS grid 排布。
  - 开关行用 `.flc-switch-row > .cbi-value-field { display: contents !important }`；`.vt-help` 固定在标题列，开关 `label:empty` 热区横向仅外扩 2px，避免遮挡 `ⓘ` 点击。
  - 状态概览卡 `createServiceStrip` 只创建一次骨架，5 秒轮询调用 `update(s)` 改文本/class，不整体重建 DOM（防按钮闪烁）；`SectionValue` 外层容器去嵌套边框；底部 `.flc-bottom-spacer` + `body.flclash-client-active .cbi-page-actions` 紧凑单行保证末行不被 sticky 保存栏遮挡。
- **订阅 / 高级 / 状态三视图响应式契约**：
  - `profiles.js`（根 `.flclash-profiles`）：订阅以 `article.flp-card` 卡片列表呈现（头部行内 `.flp-card-actions` 按钮组 + `.flp-card-info` 三块信息），不再用宽表格。移动端卡片按钮行固定单行等高（`display: flex` + `flex: 1 1 0` + `height: 34px`），**不要用 `repeat(auto-fit, minmax(...))` 网格**——该网格在 flex 列容器内容易触发初始多行布局高度缓存残留，导致按钮下方出现大片空白。顶部当前订阅 `.flp-active-card` 只改本地选中项（`activeDirty`），点击应用才真正切订阅，轮询 `paintActive` 不得覆盖未提交选择；后端返回的 `N 小时前` 等中文相对时间需在 `updatedText` 转换为 `_()` 相对时间词条，避免英文界面混中文。
  - `advanced.js`（根 `.flclash-client.flclash-advanced`，复用 `client.js` 的 `.flc-row` / `.flc-switch-row` / `.flc-group-head` 原语）：LuCI `form.TabbedSection` 的非激活页签与部分 `SectionValue` 在 `m.render()` resolve 之后才懒挂载或整体重建 `.cbi-value` 节点，因此 `markFormRows` 与 `insertGroupHeading` 必须是**幂等函数**（分组标题用 `data-flc-head-for` 判重并始终紧跟目标选项前），由 `MutationObserver`（防抖 60ms）+ 初始多次延时共同驱动，不能只跑一次。页签切换同步 `.fla-no-uci-bar`（混入配置 index 2、快照备份 index 4 隐藏 `.cbi-page-actions`）须在 `ul.cbi-tabmenu` 上用**捕获阶段** `click` 监听（LuCI 在 `<a>` 上阻断冒泡）并配合 `li` 的 `class` `MutationObserver`，离开视图时在 `cleanup` 中移除监听、断开 observer、清理定时器并关闭 `.fla-dns-panel` 自带轮询。多列数据表放进 `.fla-scroll-table`（`overflow-x: auto`）并在内部强制 `table` / `table-row` / `table-cell`（带 `!important`），否则 Vantage `≤900px` 的「tables become cards」规则会把表格拆成超长纵向卡片。
  - `status.js`（根 `.flclash-status` + `body.flclash-status-active`）：采用紧凑 `.fls-card` 卡片骨架，卡头右侧工具按钮通过 `block(title, body, cls, headerExtra)` 放入头部。连通性行固定三列单行网格（站点名 + URL 省略号同行、右对齐 RTT、定宽状态胶囊），使左列高度与右侧「出口 + 版本与更新」列天然接近；体检 `.flclash-health` 必须显式 `display: grid`（基础样式未给 display），徽标固定宽度保证列内垂直对齐。长 ISP 等单行省略并挂 `title`，不要在 IPv4 下再重复显示一遍 `org`。**注意 `<details>` 陷阱**：作者样式 `.flclash-kv { display: grid }` 优先级高于浏览器默认 UA 的 `details:not([open])` 隐藏规则，必须显式补 `.flclash-status details:not([open]) > *:not(summary) { display: none !important; }`，否则折叠面板始终展开。SPA 离开页面的 body class 清理由视图 `cleanup` 负责，测试跳转须点真实菜单链接（LuCI 为 pathname 路由而非 hash 路由）。
- **跨订阅选节点契约**：后端 `/proxies/select` 的 `group` 允许为空或过期（仅作提示），`resolve_selector` 在指定组不匹配时自动回退到包含目标节点的 selector；前端跨订阅选节点必须先 `applyProfile` 完成（等待 `taskId`）再 `selectProxy`。全局 `mixin.yaml` 的缺失出口规则只在 `apply_mixin_for_switch` 应用时剔除（不写回 mixin 文件），订阅自身规则仍严格校验。
- **轮询渲染**：WebUI 的 DNS 引擎页轮询只更新变化字段，长列表（机场 DoH / 规则源）缓存渲染结果，避免整页闪烁与重复请求。

## 7. i18n

- LuCI 新增/修改英文文案需用 `_()` 包裹，并同步更新 `luci-app-flclash/po/zh_Hans/flclash.po`（模板在 `po/templates/flclash.pot`）。
- 同一视图内保持语言风格一致：LuCI 视图统一用英文作 `msgid`、中文放 `msgstr`（避免中文 `msgid` 在英文界面原样显示中文）；`flclash.po` 变更后须同步重编并提交 `luci-app-flclash/root/usr/lib/lua/luci/i18n/flclash.zh-cn.lmo`（CI 在无 `po2lmo` 时会直接打包仓库内预编译的 `.lmo`）。改 `.lmo` 后需重启 `rpcd` 并清理 `/tmp/luci-indexcache.*`。
- **`.lmo` 二进制与哈希硬约束**（Windows 主机无 SDK `po2lmo` 时直接用仓库内 `python3 tools/po2lmo.py po/zh_Hans/flclash.po root/usr/lib/lua/luci/i18n/flclash.zh-cn.lmo`，纯标准库跨平台脚本）：
  - **文件格式没有文件头/魔数**：先是所有译文 UTF-8 字节流（从偏移 0 开始，每条按 4 字节 NUL 补齐），随后是按 `key_id` 升序排列的索引数组（每项 4 个**大端** `uint32`：`key_id, val_id, offset, length`），文件末尾再跟一个**大端** `uint32` 的索引起始偏移 `idx_offset`。普通非复数项 `val_id = 1`；`Plural-Forms` 项固定 `key_id = 0, val_id = 0`，内容是 `"Plural-Forms: "` 之后的那串文本（如 `nplurals=1; plural=0;`）。`key_id == val_hash`（译文与原文相同）的条目按官方 `po2lmo.c` 跳过。
  - **哈希必须是精确版 `sfh_hash`**（`modules/luci-base/src/lib/lmo.c`）：`init = 字节长度`（不是 0）；`rem==3` 分支为 `hash += get16; hash ^= hash<<16; hash ^= (signed char)b[2] << 18; hash += hash>>11;`，`rem==1` 也是 `(signed char)` 有符号扩展；随后 6 步 avalanche。自写哈希漏掉 `<< 18` 或漏 `+ hash>>11` 会让所有 `len % 4 == 3` 的词条全部哈希错位、界面成片显示英文。
  - 运行时 `lmo_translate` 用 `lmo_canon_hash`（先把连续 ASCII 空白折叠成单个空格并去首尾空白，再对结果字节流做 `sfh_hash(res, len)`）查表，因此 `tools/po2lmo.py` 直接用 `lmo_canon_hash` 写入 `key_id`，确保与设备运行时查找一致。
- **跨插件 `.lmo` 共目录合并冲突**：LuCI 把 `/usr/lib/lua/luci/i18n/` 下所有已装插件的 `.lmo` 合并进同一个 catalog，通用短词可能被其他插件抢译（例如 `Connectivity` 会被 easytier/homeproxy 译成 `通断`）。卡片标题、表头等 UI 文案尽量用带上下文的特定英文 msgid（如 `Network connectivity`、`Environment health`、`Connection result`），不要复用 `Connectivity` / `Environment` 这类极易冲突的单词。改完可在设备上用 `ucode` 的 `luci.core.translate` 批量校验目标 msgid 的中文返回，再到浏览器里看真实页面。

## 8. 真机验证

1. 从 Release 下载对应架构与固件格式的包（`.apk` 或 `.ipk`），核对 `sha256sums.txt`。
2. 设备安装（`apk` 同版本重装需 `--force-overwrite`）：

```sh
apk add --allow-untrusted --force-overwrite /tmp/luci-app-flclash_*.apk
/etc/init.d/flclash restart
```

3. 浏览器强刷（`Ctrl/Cmd+Shift+R`）后验证 LuCI 与 WebUI。
4. 常用排查命令：
   - 运行日志：`logread | grep -E "flclash|sing-box|dnsmasq"`
   - 防火墙规则：`nft list chain inet fw4 input`、`nft list table inet flclash`
   - 预检：`flclash-api --rules preflight`
   - DNS 引擎状态/清空缓存/刷新规则（需 Bearer secret）：
     ```sh
     SECRET="$(cat /etc/flclash/api.secret)"
     curl -s -H "Authorization: Bearer $SECRET" http://127.0.0.1:9098/flclash/api/dns/engine
     curl -s -X POST -H "Authorization: Bearer $SECRET" http://127.0.0.1:9098/flclash/api/dns/engine/flush
     curl -s -X POST -H "Authorization: Bearer $SECRET" http://127.0.0.1:9098/flclash/api/dns/engine/rules/update
     ```
   - 部署/调试期间重载 DNS 优先 `killall -HUP dnsmasq`；仅当进程缺失时再 `/etc/init.d/dnsmasq start`，避免 SSH 会话结束时把正在使用的 dnsmasq 停掉导致短暂断网。
5. 实机验证后清理临时日志与 DNS 缓存，再检查一次日志确认无持续报错。

## 9. 安全与提交规范

- **严禁入库**：`api.secret`、WebUI 登录密钥、订阅 URL 中的 token 及任何私有凭证不得提交到仓库（CI 配有 `gitleaks` 检查）。
- **日志脱敏**：贴日志前脱敏机场私有 DNS、机场/节点域名与 IP、订阅链接中的 token、节点密码与设备序列号；公共 DNS（如 `dot.pub`、`223.5.5.5`、`1.1.1.1`）与常规公网 IP 保持可读，无需脱敏；不得为图省事关闭 TLS 证书校验。
- **提交规范**：前缀使用 `feat:` / `fix:` / `ui:` / `style:` / `chore:` / `docs:`，一次提交只做一件事；保留解释“为什么不能删”的历史注释；涉及 UI 改动时建议附手机（≈390px）与桌面（≥1280px）截图。
