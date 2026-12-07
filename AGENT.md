# AGENT.md

给在本仓库里工作的 AI 代理 / 协作者的速查页。动手前先读完，能省掉大部分返工。

## 1. 这是什么

FlClash 的 OpenWrt/ImmortalWrt 移植，**一个包**同时交付三块东西：

| 组成 | 位置 | 语言 |
|---|---|---|
| LuCI 原生多视图（client / node / profiles / status / advanced…） | `luci-app-flclash/htdocs/luci-static/resources/` | 纯 JS（LuCI 视图层，无构建步骤） |
| HTML5 WebUI（`:9098/flclash/`） | `luci-app-flclash/root/www/flclash/` | 原生 ES5/ES6 + CSS，无框架、无打包 |
| 后端 `flclash-api`（REST/WS、规则与 DNS 引擎、状态机） | `flclash-api/src/` | Rust / Tokio |

sing-box **不在本仓库**，它是 feed 里 `+sing-box (>= 1.15.0-alpha13)` 依赖。本包只生成配置、接管数据面、提供界面。

## 2. 目录速查

```
luci-app-flclash/
  Makefile                     版本号 + 资源指纹（见 §4）
  htdocs/luci-static/resources/
    flclash.css                所有 LuCI 视图共用样式（§5 的约定都在这里）
    view/flclash/*.js          LuCI 视图：client / node / profiles / status / advanced
  root/www/flclash/            WebUI SPA：index.html + css/*.css + js/views/*.js
  root/usr/libexec/flclash/    只做转发的兼容 shim（真实现在 Rust 里）
  root/usr/share/rpcd/         rpcd/ucode 桥接与 ACL
flclash-api/src/
  api.rs ctrl.rs              HTTP 路由与控制器
  rules.rs                    nft / fw4 / 透明代理状态机（converge 循环也在这里）
  dnsengine/                  内置 DNS 引擎（上游、缓存、规则、审计）
  convert.rs singbox.rs       Clash → sing-box JSON 转换
.github/workflows/build-apk.yml  CI：Rust 构建 + SDK 打包 + 发布
```

## 3. 构建与校验

- **本地交叉编译时限制编译资源占用** aarch64。CI（`build-apk.yml`）负责 Rust 构建、SDK 打包与发布，本地只做静态检查。
- 提交前至少跑：

```sh
node --check luci-app-flclash/htdocs/luci-static/resources/view/flclash/*.js
node --check luci-app-flclash/root/www/flclash/js/views/*.js
node --check luci-app-flclash/root/www/flclash/js/*.js
cargo check --manifest-path flclash-api/Cargo.toml   # 有工具链时
```

- CSS 没有构建步骤，改完确认括号平衡、没有混用 `;` 缺失。
- 改了 `flclash-api/` 一定要看 CI 的 `rust-tests`：里面用真实 `sing-box` 二进制跑 `sing-box check`，转换器回归只有它能抓到。

## 4. 版本与缓存（最容易踩）

`luci-app-flclash/Makefile` 的 `PKG_VERSION` / `PKG_RELEASE` 决定包版本；
**前端缓存戳不再靠它，靠内容哈希**：

- `postinst` 调用 `/usr/libexec/flclash/ui-stamp`，对**所有已安装的前端资源**
  （5 个 LuCI 视图 + `flclash.css` + `flclash.js` + `compat.js` + 整个
  `/www/flclash/**/*.js|css`）算一个 md5，生成 `版本_r版本_哈希` 的标签；
- 该标签会写进 `compat.js` 的 `FLCLASH_UI_VERSION`（LuCI 的
  `L.env.resource_version`）、版本化副本文件名与菜单 path，并给 `flclash.css`
  加 `?v=`；WebUI 的 `__FLCLASH_VER__` 占位符同样替换。
- 所以**不用为了刷缓存去 bump 版本**：内容变了戳就变。`PKG_RELEASE` 只在你要
  发新包时按语义决定。
- 手工把文件拷到设备上调试时，**拷完跑一次**：

```sh
/usr/libexec/flclash/ui-stamp 2.2.1 2   # 不传则用 dev-0
```

它会把版本化副本、菜单 path、`?v=` 和 WebUI 占位符一起更新，并清
`/tmp/luci-indexcache.*`。**重复运行是幂等的**。
- WebUI（`:9098/flclash`）由 `flclash-api` 以 `Cache-Control: no-store` 提供，
  正常刷新即可；LuCI 由 uhttpd 提供，只有 ETag，靠上面的内容戳失效。
- `flclash-api/Cargo.toml` 的版本与 `PKG_VERSION` 保持同步（CI 会检查
  `compat.js` 里的 `FLCLASH_UI_VERSION` 与 `PKG_VERSION` 一致，改版本别漏）。

## 5. 界面约定（LuCI + WebUI）

这些是已经在真机上踩过的坑，新代码请沿用：

- **作用域**：LuCI 样式写进 `flclash.css`，选择器优先用 `#cbi-flclash`（`form.Map` 渲染出的容器 id 是 `cbi-<config>`），避免污染其它 LuCI 应用。
- **断点**：LuCI `@media (max-width: 760px)` / `420px`；WebUI `859 / 620 / 560 / 380`。手机优先验证 360–400px 宽度。
- **长值必须能换行**：DNS/订阅 URL、节点名、错误信息都是超长无空格串。一律 `overflow-wrap: anywhere` + `word-break: break-word`，不要给它们 `white-space: nowrap`。
- **表格**：宽表放 `.table-wrap`（WebUI）或 `overflow-x:auto` 容器；低优先级列加 `c-opt`，WebUI 在 ≤560px 会自动隐藏。别让 9 列 nowrap 在手机上互相挤成省略号。
- **按钮不许被压缩**：`flex: 0 0 auto` + `white-space: nowrap`。否则手机上一个「查询」会被挤成两行，配 `border-radius: var(--radius-pill)` 直接变蓝色圆圈。
- **表单行**：手机上一律标题在上、控件在下、控件占满整行（`#cbi-flclash .cbi-value` 已处理，新加的容器沿用同一套类名）。
- **颜色/圆角/间距**用主题变量（`var(--primary)`、`var(--radius-card)`…），不要硬编码色值，否则亮暗主题切换会翻车。
- **WebUI 无框架**：视图是字符串模板 + 原生 DOM，事件用 `ui.$` 取节点后 `addEventListener`；不要引入第三方库。

## 6. i18n

- LuCI 字符串用 `_()` 包住；`po/zh_Hans/*.po` 是中文翻译源，新增/修改字符串请同步（`po/templates` 是模板）。
- 现状中文直写与英文 `_()` 混用，跟紧上下文风格即可，但**同一个页面内保持一致**。

## 7. 真机验证

1. CI 产物是 `luci-app-flclash_<ver>_<arch>_<distro>.apk|ipk`，从 Release 下载并校验 `sha256sums.txt`。
2. 安装（apk 设备，同版本重装要加 `--force-overwrite`）：

```sh
apk add --allow-untrusted --force-overwrite /tmp/luci-app-flclash_*.apk
/etc/init.d/flclash restart
```

3. 浏览器强刷（`Ctrl/Cmd+Shift+R`）后再看 WebUI，避免旧缓存误导排查。
4. 看运行日志：`logread | grep -E "flclash|sing-box"`；nft 规则：`nft list chain inet fw4 input`。

## 8. 安全

- `api.secret`、WebUI 登录密钥、任何 token **不得进仓库**，CI 有 gitleaks 兜底。
- 提 issue/PR 时贴日志前先脱敏：订阅地址、节点密码、公网 IP、设备序列号。
- 不要为了「跑通」而关掉证书校验或者临时开 `--allow-untrusted` 之外的降级开关。

## 9. 提交规范

- 前缀：`feat:` / `fix:` / `ui:` / `style:` / `chore:` / `docs:`，一次提交只做一件事。
- 说明写清「为什么」，代码注释写清「这行为什么不能删」——本项目里大量注释都在记录踩过的坑，别随意精简。
- 改 UI 的 PR 附手机（≈390px）与桌面（≥1280px）截图，能省掉一轮 review 往返。
