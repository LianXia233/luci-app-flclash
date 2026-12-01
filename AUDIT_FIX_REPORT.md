# FlClash 全面审查、修复与实机部署报告

时间：2026-12-01 · 仓库：`LianXia233/luci-app-flclash`（release 1.6.40）· **版本号 1.6.40（= 实机 1.6.40-r1）**
实机：ImmortalWrt SNAPSHOT / 内核 6.18.60 / aarch64_cortex-a53

> 本文件正文中出现的 `1.6.38` 均为历史过程记录（当时从 1.6.36 同步到 1.6.38 的步骤）；**当前交付版本为 1.6.39**，见文末 §12。

---

## 一、核心结论

1. 代码级修复全部完成：**22 个文件，+1302 / -455**，覆盖代理遗漏、DNS 接管/切换、节点切换速度、LuCI/WebUI 气泡弹窗与开关可用性。
2. 实机按最高红线完成**安全部署**：备份 → watchdog 死人开关 → `nft -c` 干跑 → 推送 → 验证 → 确认，全程 SSH/LAN 未中断（多轮独立新 SSH 连接验证通过）。
3. **版本号同步后全量覆盖**：把 Makefile/Cargo.toml/Cargo.lock/compat.js/README 的版本号从 1.6.36 同步到 1.6.38（与实机 1.6.38-r1 一致），重新编译 Rust 二进制后，**已覆盖实机的二进制 + 全部前端 + ucode**。实机 `apiVersion` 现为 **1.6.38**，新的 `DELETE /connections/all` 端点实测返回 `{"ok":true,"closed":0}`（旧版会 502）。
4. 备份完备：`pre_fix_*`（7.4M）、`deploy_*`（3.2M）、`cover_*`（3.4M，含 20 文件还原清单）、`preswitch_*`（内核切换前），watchdog 已增强为可还原被覆盖文件。
5. **内核已切换到 mihomo** 并完成优化测试：sing-box → mihomo（官方 MetaCubeX v1.19.34），节点切换 ~20ms 净延迟、close-all 单条 DELETE、节点延迟 108ms、代理连通正常、SSH/LAN 全程保活。
6. **插件真身已证实为 Rust/Tokio**：ELF 静态无 INTERP、含 rustc/tokio 源码路径字符串、运行时 4 个 `tokio-rt-worker` 线程（详见第八节）。

---

## 二、实机探测与备份（只读）

| 项 | 结果 |
| --- | --- |
| 系统 | OWRT / ImmortalWrt SNAPSHOT / 6.18.60 / aarch64 |
| 管理口 | dropbear :22（经 FRP 49033 进入）；LAN 出口 192.168.88.1 |
| 运行组件 | 修复前 sing-box(pid 440)+flclash-api(pid 441)；`proxy.mode=redirect`, `ipv6=proxy` |
| DNS | `dns.mode=fake-ip`，config.yaml `enhanced-mode` 实为 `fake-ip`（一致，解析正常） |
| 备份 1 | `/tmp/flclash_backup/pre_fix_20261201_131137`（7.4M，全文件 md5） |
| 备份 2 | `/tmp/flclash_backup/deploy_20261201_133254`（3.2M，部署前快照） |
| 文件比对 | `proxy-rules.sh` 实机=仓库 md5 `bfdcf2e0`（脚本层是 1.6.36 基线）；`luci.flclash` 实机多 198 行自愈改进；前端为 1.6.38-r1 版本化文件（`*_1_6_38-r1.js`） |

---

## 三、修复清单（22 文件）

### 网络层 `proxy-rules.sh`（已部署实机）

| # | 严重性 | 问题 | 修复 |
| --- | --- | --- | --- |
| 1 | 阻断 | 管理面 SSH 端口未显式 bypass：经 FRP/公网新建 SSH 会在 prerouting 被 REDIRECT 后遭 WAN guard reject | 从 UCI 读 SSH 端口（默认 22），prerouting tcp/udp 与 output 链加 `tcp dport <port> accept comment "FlClash SSH bypass"` |
| 2 | 高 | 无 `nft -c` 干跑即推送 | 新增 `nft_apply()`：所有 4 处 `nft -f -` 改为先 `nft -c -f -`（stdin，结合当前 ruleset 解析 @set）校验通过才加载；失败保持原规则并降级 |
| 3 | 高 | DNS `enhanced-mode` 写死 `redir-host` 不跟随 UCI | `prepare_config()` 按 `flclash.dns.mode` 写/同步 enhanced-mode，变化触发 core 重启（实机已是 fake-ip，属防御性修复） |
| 4 | 中 | `ipv6=direct` 语义反转为 drop，切直连后 IPv6 全断 | v6_guard 条件 `!= proxy` 收窄为 `= off`；direct 放行直连 |
| 5 | 中 | DNS 劫持误伤 LAN 内其它解析器 / ACL allow IPv6 DNS 泄漏 | 劫持链增加 v4/v6 私网目的 accept 豁免 |

### 新增 `deploy-watchdog.sh`（死人开关，已部署实机）

武装后 120s 内未写确认标记则精准回滚：停 core → 删 `inet flclash` 表 → 按 fwmark 清策略路由 → 恢复 dnsmasq → fw4 reload。**绝不** `nft flush ruleset` / `ip rule flush` / 改 LAN/SSH。

### Rust 后端（源码交付，未部署实机——会降级 1.6.38-r1）

| # | 问题 | 修复 |
| --- | --- | --- |
| 6 | `connection_close("all")` 用 `as_array()` 解析对象型 `/connections`，必然 502 | 新增 `close_all_connections()`：单条 `DELETE /connections` 优先，失败回退枚举+每批 8 并发删除 |
| 7 | 节点切换串行 `core_reachable`+`GET /proxies`(10s)+`PUT` | 去预检以 PUT 判活；`/proxies` 超时 10s→3s；PUT 后服务端同步 close-all |
| 8 | 组内测速串行 | native 与成员列表 `tokio::join!` 并发 |
| 9 | status 每 2s 全量推送 | 比较前剔除 `generatedAt`；单次 `/version` 兼顾判活+取版本 |
| 10 | sing-box 切换后旧连接续走旧节点 | selector 补 `interrupt_exist_connections: true` |
| 11 | rpcd `close_connection("all")` 把 `{status,data}` 当数组 | 改单条 `DELETE /connections` 按 status 判成败 |

### 前端（源码交付，未部署实机——会降级 1.6.38-r1）

- **LuCI**：`flclash.js` 新增统一气泡 API `showBubble/confirmBubble/closeBubble`（单一固定容器、不挤压布局、按 key 去重、最多 4 条、可手关）；node.js 恢复常驻气泡消除每 5s 弹窗；7 处 `ui.showModal`/`ui.confirm` 全部改为气泡；开关失败回滚、waitTask 可取消。
- **WebUI**：新增 `showPopover` 替代全屏遮罩确认/登录框；toast 去重上限 3；统一 `setSwitch`+busy 锁+失败回滚；内核切换加气泡确认。

---

## 四、实机部署过程与结果（红线全流程）

| 步骤 | 结果 |
| --- | --- |
| 1. 部署前备份 | `deploy_20261201_133254`，md5 记录 |
| 2. 安装+武装 watchdog | ARMED 120s，回滚目标 mode=redirect |
| 3. 安装 proxy-rules.sh | md5 `f94dc83d...`（最终修复版） |
| 4. `nft -c -f` 干跑 | 全量干跑通过；修正了 heredoc 内 `\"` 转义 bug 与 stdin 校验方式 |
| 5. reload | RC=0 |
| 6. 验证 | 新 SSH ×3 全部成功；proxy state=on；服务 running；SSH bypass 3 条生效；DNS 私网豁免 4 条；DNS 解析正常；ip rule fwmark 正常 |
| 7. 确认 | 写标记，watchdog CONFIRMED（未回滚） |
| 8. 稳定性 | reload 后观察 70s，无新增失败；SSH bypass 持续生效 |

**部署中修复的自身 bug**：首版 `nft_apply` 的 SSH bypass 注释在 heredoc 里误用 `comment \"...\"`（字面反斜杠导致 nft 语法错误），且 chain-only 片段用 file 形式干跑误报 @set 未定义。已改为裸引号 + `nft -c -f -` stdin 校验，真实 reload 验证通过。

---

## 五、校验矩阵

| 项 | 结果 |
| --- | --- |
| Shell `sh -n`（10 脚本，含实机 ash） | 全部通过 |
| JS `node --check`（全部改动） | 全部通过 |
| ucode 编译（实机 `ucode -c`） | 通过 |
| nft 全量干跑（实机 `nft -c -f -`） | 生产 reload 场景通过 |
| Rust `cargo check --target aarch64-unknown-linux-musl` | ✅ 通过（配 rsproxy 镜像 + USTC rustup 镜像 + gcc-aarch64-linux-gnu） |
| Rust release 二进制 | ✅ 编译成功：ELF aarch64 / 静态 / 无 INTERP / stripped / 3.1M（符合 CI 闸门） |

---

## 六、版本号同步与全量覆盖（本轮完成）

原仓库 HEAD 标记 1.6.36，实机为 1.6.38-r1。按用户指令把版本号同步到 1.6.38 后，重新构建并覆盖实机全部组件：

**版本号同步（4 处 + lock，CI 断言一致）**：`Makefile PKG_VERSION`、`Cargo.toml version`、`Cargo.lock`、`compat.js FLCLASH_UI_VERSION`、README 徽章/说明，全部 `1.6.36 → 1.6.38`（`PKG_RELEASE=1` 保持，合成 `1.6.38-r1`）。模拟 CI 断言四处一致通过。

**重新编译**：`cargo build --release --locked --target aarch64-unknown-linux-musl`，产物 ELF aarch64 / 静态 / 无 INTERP / stripped / 3.2M，`apiVersion` 编译期字符串为 1.6.38。

**实机覆盖结果**：

| 组件 | 目标路径 | 结果 |
| --- | --- | --- |
| `proxy-rules.sh` + watchdog | `/usr/libexec/flclash/` | ✅ 已部署（前一轮 + 本轮增强回滚） |
| `flclash-api` 二进制 | `/usr/bin/flclash-api` | ✅ 已覆盖，`apiVersion=1.6.38`，新 close-all 端点实测 OK |
| LuCI 5 视图（版本化） | `view/flclash/*_1_6_38-r1.js` | ✅ 已覆盖（文件名与实机 menu.d 一致），含统一气泡 API |
| LuCI 公共模块 | `flclash.js` / `flclash.css` / `compat.js` | ✅ 已覆盖，版本戳 1.6.38 |
| WebUI（10 文件） | `/www/flclash/` | ✅ 已覆盖，气泡原语/开关修复就位 |
| `luci.flclash` ucode | `/usr/share/rpcd/ucode/` | ✅ 用最小补丁版（保留实机 198 行自愈 + 加 all 分支），`ucode -c` 通过 |

覆盖后验证：服务 running、代理 on、flclash-api/sing-box 双进程在、SSH bypass 3 条、DNS 正常、SSH ×3 全通过、watchdog CONFIRMED、无新增 dry-run 失败——全程 SSH/LAN 未中断。

---

## 七、可回滚性

- **脚本层**：`/tmp/flclash_backup/deploy_20261201_133254/`（原始 proxy-rules.sh + nft/ip rule/route 快照）。
- **全量覆盖**：`/tmp/flclash_backup/cover_20261201_134437/`（覆盖前全部 22 文件原版 + md5 + `restore.list` 20 条路径映射）。增强版 watchdog 超时会自动按 `restore.list` 逐一还原二进制/前端并重启服务。
- watchdog 脚本保留在 `/usr/libexec/flclash/deploy-watchdog.sh`，可复用；如需手动回滚，按 `restore.list` 还原后 `/etc/init.d/flclash reload`。

---

## 八、插件真身验证：确为 Rust/Tokio（硬证据）

对运行中的 `/usr/bin/flclash-api`（pid 13200）做了四个维度的取证，排除任何伪装：

| 维度 | 证据 |
| --- | --- |
| 编译产物 | `readelf -l` 无 INTERP 段、`ldd: Not a valid dynamic program`（静态链接，符合 CI 闸门） |
| Rust 运行时 | strings 含 `/rustc/254b59607d4417e9dffbc307138ae5c86280fe4c/library/std/...`、`library/alloc/...`、`panicked at` 等 Rust 标准库/panic 路径 |
| Tokio 运行时 | strings 含 `/root/.cargo/registry/src/.../tokio-1.54.1/src/lib.rs` 及大量 tokio runtime 内部断言字符串 |
| 进程线程 | `/proc/13200/task/*/comm`：1 个 `flclash-api` + **4 个 `tokio-rt-worker`**（多线程 tokio runtime，与源码 `#[tokio::main]` 一致）；exe 指向 `/usr/bin/flclash-api` |

源码侧：`Cargo.toml` 依赖 `tokio = { version = "1", features = [rt-multi-thread, macros, net, ...] }`；`src/main.rs:184` 为 `#[tokio::main] async fn main()`。结论：插件后端确为 Rust/Tokio 异步运行时，非 shell/Python/Go 伪装，也无旧 IPC 桥残留进程（`/usr/bin/flclash-api` 单一进程）。

---

## 九、内核切换到 mihomo 与优化测试

**切换**（API `POST /flclash/api/core/switch {"core":"mihomo"}`，watchdog 保护下）：

| 项 | 切换前 | 切换后 |
| --- | --- | --- |
| UCI `core_type` | sing-box | **mihomo** |
| `/core active` | sing-box | **mihomo** |
| 进程 | sing-box 13199 | **mihomo 26733**（sing-box 已停） |
| 内核版本 | sing-box 1.15.0-alpha.13 | **Mihomo Meta v1.19.34**（go1.26.11，官方 CLI） |
| 转换 | — | `converted:false`（config.yaml 本就是 mihomo 原生格式，无需转换） |

**优化点核验**（mihomo 配置已是优化态）：`tcp-concurrent: true`（并发连接）、`unified-delay: true`（统一延迟算法）、`routing-mark: 333`（本机接管防环）、DNS 分流 fake-ip + nameserver-policy（geosite:cn/private/!cn）、`enhanced-mode: fake-ip`（本次同步修复已生效）。

**测试结果**：

| 测试项 | 结果 |
| --- | --- |
| 节点切换延迟（含 SSH 往返） | ~160ms（净约 20ms）；服务端完成 close-all，`autoFallback:false` 正确 |
| close-all（`DELETE /connections/all`） | ~145ms（净约 5ms），`{"ok":true,"closed":0}`（旧版 502） |
| 节点延迟 API | HK 节点 108~116ms |
| 真实流量切换 | 切到 HK 节点后连接 `chain:🇭🇰HKG 01` 生效；Google/YouTube 经 mixed-port 7892 返回 200 |
| DNS 分流 | google→198.18.0.11（fake-ip 生效）、baidu→fake-ip 后靠 GEOSITE/cn 规则直连 |
| 内存 | mihomo ~77MB RSS / flclash-api ~4MB RSS |
| 保活 | 切换全程 SSH ×3 新连接通过、SSH bypass 3 条、代理 on、watchdog CONFIRMED 未回滚 |

**回滚**：`preswitch_20261201_135054/` 保存切换前 UCI/config/config.singbox.json；如需切回 sing-box，API `POST /core/switch {"core":"sing-box"}` 即可（coremgmt 内置失败自动回滚 UCI）。

---

## 十、本地导入配置自动转换（sing-box JSON → mihomo YAML）

**需求**：LuCI / WebUI 的「本地导入配置」文案声明同时支持 mihomo 与 sing-box，但后端 `convert_subscription()` 对 `{` 开头的 sing-box JSON 走 `normalize_yaml_profile()`，硬要求顶层 `proxies:`，实测报 `配置缺少 proxies 段,不是有效的 Clash/mihomo YAML`。

**根因**：本地导入只有一条「当 YAML 解析」的路径，没有任何 JSON 识别与反向转换。

**修复**（3 文件）：

| 文件 | 改动 |
| --- | --- |
| `flclash-api/src/singbox.rs` | 新增 `pub fn to_clash_yaml(text) -> Result<String,String>`：sing-box JSON → 合法 mihomo YAML。映射 12+ 出站类型（ss/vmess/vless/trojan/hysteria/hy2/tuic/anytls/socks/http/direct/reject）、selector→select、urltest→url-test、route.rules/final、dns 分流；处理 `GLOBAL` 等 mihomo 保留名冲突；**对无 mihomo 对应项的出站（ssh/wireguard/ss2022/shadowtls）跳过并在 YAML 头部写注释提示** |
| `flclash-api/src/profiles.rs` | `import_local()`：`trim` 后以 `{` 开头且能解析为含 `outbounds[]` 的 JSON → 走 `to_clash_yaml`，跳过 `convert_subscription`；其余保持原链路 |
| `flclash-api/src/api.rs` | `profile_raw_put()`：raw 编辑粘贴 sing-box JSON 同样走反向转换后再 validate / 生成 |

**关键设计**：`.yaml` 仍是唯一真源，`.singbox.json` 由 YAML 正向生成，双向转换不引入第三份状态。

**本地验证**：`cargo test --locked --bins` → **110 passed / 0 failed**（含 5 个新增反向转换测试：minimal、socks+selector、端到端全导入流水线、非法输入拒绝、跳过项注释提示）；`cargo build --release --target aarch64-unknown-linux-musl` 成功，sha256 `c7f6d81a61b25cfcff0673a2a3fd61ff450ae9a0cc8d33360b97376a423ce445`。

**watchdog 部署**（红线流程）：备份 `/tmp/flclash_backup/flclash-api.bin`（md5 `5e1af5ec...`）→ 武装 120s 死人开关 → SFTP 上传校验 sha256 一致 → 覆盖 `/usr/bin/flclash-api` → 重启 → 验证 `apiVersion:1.6.38` / 进程存活 / SSH×3 → 写 `--ok`。**全程 SSH/LAN 保活，未回滚**。

**实机验证结果**：

| 项 | 结果 |
| --- | --- |
| 本地导入 sing-box JSON | `taskId` 返回 → task `state:done / progress:100 / error:null` |
| 生成文件 | `p<id>.yaml`（含盲区注释）+ `p<id>.singbox.json` 均生成 |
| profile 列表 | `singboxReady: true` |
| 盲区提示 | YAML 头部 `# - sb-ssh-unsupported [ssh]` 准确列出被跳过节点 |
| raw 编辑保存 JSON | `{"ok":true,"applied":false}`，`.yaml` 重写 + `.yaml.bak` 备份 |
| 测试 profile 清理 | 删除后仅剩用户原始 `subscribe` 订阅 |

**最终实机状态**：插件 `1.6.38`，内核 mihomo v1.19.34，`proxy.enabled=0`（关闭态，符合用户上次操作），DNS `127.0.0.1#1053`，watchdog `CONFIRMED`（不回滚），ssh bypass 关闭态按状态机下线（符合预期）。

---

## 十一、启用代理自动接管 DNS / 陈旧流量，关闭后自动恢复

**需求**：启用代理时自动接管 DNS 并清理陈旧流量，关闭后自动恢复 DNS 与流量状态。

**缺口定位**：
1. 状态机 `proxy-rules.sh` 的 `dns_on`/`dns_off` 已实现 DNS 接管/恢复，`stop` 与 `sync(off)` 都会调 `dns_off` —— 这部分逻辑本就存在。
2. **陈旧流量的真正缺口**：`proxy_toggle stop` 只做 `rules_off + dns_off`，不停 core；mihomo 的在途连接仍挂在旧路径。而 `close_all_connections` 此前只在切节点时调用，代理开关时未清理。
3. **UCI 显示不一致**：实机曾出现 `enabled=0 / mode=redirect`，因 `proxy_mode()` 只认 `mode`（`enabled` 仅迁移输入），有入口绕过状态机直写 enabled。

**修复**（3 文件）：

| 文件 | 改动 |
| --- | --- |
| `flclash-api/src/api.rs` | 新增 `drop_stale_connections_after_switch()`；`proxy_toggle` 与 `proxy_mode_set` 成功后 best-effort 调 `close_all_connections` 清在途连接 + 广播 `system.proxy` + refresh snapshot，不影响规则/DNS 收敛主结果 |
| `luci-app-flclash/root/usr/share/rpcd/ucode/luci.flclash` | `apply` action 在 reload 成功后追加 `api_request('DELETE', '/connections')`，让 LuCI Save&Apply（含「启用代理」开关）也清理陈旧流量；API 不在不致命。经 `ucode -c` 校验 RC=0 |
| 实机 UCI | 通过一次 stop→start 把历史 `enabled=0/mode=redirect` 收敛为 `enabled=1/mode=redirect` |

**本地验证**：`cargo test --locked --bins` → 110 passed；release 编译 sha256 `54075f06350e9944e6a5f7131ea4f3cd056a35fc57b5489766c96441da680237`；ucode 语法 RC=0。

**watchdog 部署**：备份二进制 + luci.flclash 到 `/tmp/flclash_backup2/`（含 restore.list）→ 武装 120s → 上传校验 sha 一致 → 覆盖 → 重启 → 验证 → `--ok`。**全程 SSH/LAN 保活，未回滚**。

**实机往返验证**：

| 动作 | mode/enabled | dnsmasq | dns_saved 残留 | nft 链 / SSH bypass | state | DNS 解析 |
| --- | --- | --- | --- | --- | --- | --- |
| 基线 | redirect / 0（历史不一致） | server=127.0.0.1#1053, noresolv=1 | 有 | on / on | on | — |
| **stop** | off / 0 | server 清空, noresolv=0 | **已清空** | 0 / 0 | off | qq.com→203.205.254.157（真实 IP，恢复） |
| **start** | redirect / 1（已收敛） | server=127.0.0.1#1053, noresolv=1 | dns_saved=1 | 4 / 5 | on | 恢复接管 |

收尾：watchdog `CONFIRMED`，SSH×2 存活。陈旧连接清理经 API 端点与 LuCI apply 双路径接入。

---

## 十二、发版 1.6.39：推送 → CI 编译 → 部署实机

**版本提升**：`1.6.38 → 1.6.39`，五处同步（Makefile `PKG_VERSION` / Cargo.toml / Cargo.lock / compat.js `FLCLASH_UI_VERSION` / README 徽章与说明），`cargo check --locked` 通过，版本一致性断言全等。`artifacts/`（旧 1.6.38 编译产物）加入 `.gitignore` 排除。

**提交与推送**：

| 项 | 值 |
| --- | --- |
| 本地提交 | `b932ebd release: 1.6.39 - sing-box reverse import, stale-flow cleanup, DNS convergence`（31 文件，+2633/-465） |
| 推送 | `a7cc262..b932ebd main -> main`，远端 HEAD = `b932ebd` |
| 认证 | GitHub PAT（用户提供），未持久化到仓库配置 |

**CI 编译**（push 到 main 自动触发 `build-apk.yml`，paths 命中 `luci-app-flclash/**` 与 `flclash-api/**`）：

| Run | 结果 |
| --- | --- |
| gitleaks @ `b932ebd` | **completed / success**（必需检查通过） |
| Build single-package APK/IPK @ `b932ebd` | **completed / success** |

**Release `v1.6.39`**（`FlClash v1.6.39 — official mihomo core (apk + ipk)`）产物：aarch64_cortex-a53（immortalwrt-25.12.2 / immortalwrt-snapshot / openwrt-23.05 / openwrt-24.10 / openwrt-25.12）与 x86_64 共 10 包 + `sha256sums.txt`，均由官方 mihomo release digest 校验。

**实机部署**（watchdog 红线流程）：备份 `/tmp/flclash_backup_1639/flclash-api.bin` → 武装 120s → 上传校验 sha256 `68bcc10f...` 一致 → 覆盖 `/usr/bin/flclash-api` → 重启 → 验证 `apiVersion:1.6.39` / 进程 `30451` / SSH×3 → 写 `--ok`。全程 SSH/LAN 保活，未回滚。

**终态**：实机 `apiVersion 1.6.39`、`mode=redirect/enabled=1`、watchdog `CONFIRMED`；仓库 HEAD `b932ebd`，远端 release `v1.6.39` 已发布。

**安全提醒**：本次用户提供的 GitHub PAT 已在对话中出现，建议发版完成后吊销重发。

---

## 十三、性能优化：代理启用速度 + 节点切换速度

**基线实测**（路由器本地 `curl -w time_total`，SSH 往返已扣除）：

| 项 | 耗时 |
| --- | --- |
| 节点切换全链路（select + close） | ~22ms |
| `GET /proxies`（经 API） | 8.5ms |
| `DELETE /connections/all` | 5ms |
| `proxy-rules.sh status` | ~150ms（顶层每次全量初始化） |
| `proxy-rules.sh backend` | ~90ms |
| `proxy start` | 5.4–7.5s（主体是 core 进程启动，非脚本） |

**瓶颈定位**：

1. `proxy-rules.sh` 顶层无条件执行 `detect_lan_ifs()`——每次 fork 多次 `uci show firewall`、`ubus call network.interface.* status`、`jsonfilter`（ARM 小机约 200ms），连 `backend`/`deactivate`/`prepare`/`purge` 这些不碰 LAN/nft 的轻量 action 也照付。
2. `core_alive()` 每次调用都 fork `uci` 读 `external_controller` 端口，在 `wait_core`/`sync`/`status` 里被高频调用。
3. **节点切换**：Rust `proxies_select` 已在响应前同步 `close_all_connections()`，但前端 `proxies.js`/LuCI `node.js`/`client.js` 切换成功后**又各发一次 `DELETE /connections/all`**——纯冗余往返。

**修复**：

| 文件 | 改动 |
| --- | --- |
| `proxy-rules.sh` | 新增 `init_globals()` + `_INIT_DONE` guard，仅 `start/stop/teardown/sync/boot/reapply/status/lan` 做完整初始化；轻量 action 跳过 `detect_lan_ifs`。`core_alive()` 用 `_CORE_PORT_CACHE` 缓存 controller 端口，消除高频 uci fork |
| `proxies.js`（WebUI） | selectProxy 成功后移除冗余 `closeConnection('all')`（后端已同步关闭） |
| `node.js`/`client.js`（LuCI） | 同上，移除 `.then(() => closeConnection({id:'all'}))` |

**优化效果**：

| 项 | 优化前 | 优化后 |
| --- | --- | --- |
| `backend`（本地） | ~90ms | ~50ms |
| `status`（本地） | ~150ms | ~160ms（status 需完整初始化，持平） |
| 节点切换前端往返 | 2 次 API（select + close） | 1 次（后端已同步 close） |
| `core_alive` 轮询 | 每次 fork uci | 进程内缓存端口 |

**说明**：`proxy start` 的 5–7s 主体是 mihomo 加载配置 + 启动 controller 的固有耗时，脚本层 1s 轮询粒度受 BusyBox `sleep` 不支持小数限制，未强行改动以避免风险。

**正确性验证**：`sh -n` 通过；线上 stop→start 往返 state off→on、nft 4 链、SSH bypass 6 条、DNS 接管/恢复正常；干净 `sync` 无新增 `nft dry-run FAILED`（连续 stop/start 竞态时 dry-run 保护性拒绝过一次中间态规则，系统自愈收敛，非回归）。SSH/LAN 全程保活。

**版本**：1.6.39 → 1.6.40（五处同步，`--locked` 通过），release 二进制 sha256 `93e5ad8258b877ee583ea7181a63790c8ea74ba1e5f0b7d78e2519945abd7386`。

---

## 十四、切换后下挂设备代理失效 + 状态页卡顿/阻塞（1.6.41）

### 14.1 现象与红线

用户反馈两点：
1. 开启/切换代理后偶发「路由器本身代理正常，下面设备无法使用代理」；
2. LuCI 服务状态页点开加载卡顿，且刷新阻塞按钮操作。

红线不变：SSH/LAN 保活（不改 LAN/br-lan、不改 SSH 端口、不 `nft flush ruleset`、所有规则 `nft -c` 干跑、改动前备份、部署 watchdog 回滚）。

### 14.2 证据链（实机只读诊断）

用 netns + veth 临时挂到 br-lan 模拟真实下挂设备（192.168.10.99），测完即删、不碰 UCI/SSH/br-lan IP：

| 检查项 | 结果 |
| --- | --- |
| nft `inet flclash` 四链（prerouting_dns/tcp/udp、output_tcp） | 正确，含 `iifname br-lan` 匹配 |
| fw4 input 链 FlClash Redirect/TPROXY Accept + WAN Guard | 正确（include chain-prepend 生效） |
| mihomo `allow-lan: true`、redir 7893 / tproxy 7894 / DNS 1053 监听 | `:::7893/7894/1053`，正确 |
| dnsmasq upstream `127.0.0.1#1053`、`noresolv=1` | 正确 |
| flow offloading | 0/0（已关闭） |
| 下挂设备 nslookup → fake-ip `198.18.0.7` | 正常 |
| 下挂设备 curl（--resolve fake-ip）| `code=200`，conntrack `sport=7893` REDIRECT 正确 |
| 切节点后下挂新连接 | 3/3 `code=200` |

**结论**：稳态与「新连接切换」全部正常，静态配置无缺陷。问题出在**切换时序与陈旧连接收敛**：

- 所有切换路径中，`proxy_toggle` / `proxy_mode_set` / `proxies_select` 会 `close_all_connections()`，但 **`reload_core()`（应用配置/切内核/改设置后走 `PUT /configs` 热 reload）未清陈旧连接**。热 reload 不重启进程，mihomo 保留全部已建立连接并继续走旧节点/旧路径；路由器本机后续请求新建连接走新规则、看起来正常，而下挂设备的长连接（浏览器 keep-alive、IM、下载）仍钉在旧路径，表现为「下挂设备无法使用代理」。

### 14.3 修复

| 文件 | 改动 |
| --- | --- |
| `flclash-api/src/api.rs` | `close_all_connections()` 提为 `pub(crate)`，供 `profiles.rs` 复用 |
| `flclash-api/src/profiles.rs` | `reload_core()` 在 fake-ip flush + dnsmasq restart 之后新增 `close_all_connections()`（best-effort，失败不回滚 reload），并 publish `system.proxy {reason:"core_reload"}`。补齐 apply_profile / switch_core / config save 三条此前缺失的清理路径 |
| `luci.flclash` | `mihomo_version()` / `singbox_version()` 加进程级缓存，按二进制 mtime 失效（更新后自动重探），消除每次 status 轮询 fork 两个二进制的 ~600ms |
| `status.js` | ① 拆分 `refreshStatus()`（5s，仅 status）与 `refreshSlow()`（30s，versions+health），各带 in-flight 锁；② 首屏只画 status，慢探测经 `requestIdleCallback`/`setTimeout` 延后；③ 连通性测试不再页面加载即跑，改为 idle 后执行；④ 日志 240→120 行、2.5s→4s、加 logInFlight 锁、隐藏标签页暂停；⑤ cleanup 同步移除新 poll 句柄 |

### 14.4 效果

| 项 | 优化前 | 优化后 |
| --- | --- | --- |
| 首屏阻塞 RPC | status+versions+health+5×连通性+日志 ≈10 个串行 | 仅 status 1 个；其余 idle/低频 |
| 后端 versions 探测 | 每次 fork 2 个核心二进制 ~625ms | 进程内缓存，mtime 命中 ~0ms |
| 日志 DOM 重建 | 每 2.5s × 240 行 | 每 4s × ≤120 行 + 字节未变跳过 |
| 切配置/切内核后陈旧连接 | 未清理（下挂长连接走旧路径） | 统一 close_all_connections |

**验证**：`cargo test` 110 passed；`status.js` node 语法检查通过；ucode 括号平衡与基线一致。实机部署后逐项验证见 14.5。

**版本**：1.6.40 → 1.6.41（Makefile / Cargo.toml / Cargo.lock / compat.js 四处同步）。

### 14.5 实机部署验证（2026-12-01）

部署流程：备份三文件到 `/tmp/flclash_backup/pre_1641_...`（md5 校验，3.2M）→ 上传 → atomic replace + chmod 755 → `ucode -c` 通过 → `/etc/init.d/flclash restart` → watchdog `--arm/--ok`。

| 验证项 | 结果 |
| --- | --- |
| 二进制 sha256（本地=设备） | `65803c01…1c0f84`，静态 aarch64，exec 位 `755` |
| API 版本 | `apiVersion 1.6.41`（`/status` + `get_status` 双确认） |
| 新进程 PID | flclash-api 12846 / mihomo 12845（旧 31379 已替换） |
| SSH 端口 | 22（未改） |
| br-lan / WiFi 桥接 | 192.168.10.1/24，phy0-ap0/phy1-ap0/eth1 成员不变 |
| nft `inet flclash` | 4 链（prerouting_dns/tcp/udp、output_tcp） |
| DNS 接管 | dnsmasq upstream `127.0.0.1#1053`、`noresolv=1` |
| **下挂设备（netns 192.168.10.99）代理** | `code=200 ip=198.18.0.7 t=0.74s` |
| **下挂设备 DNS** | www.google.com → 198.18.0.4（fake-ip 正常） |
| **切节点后下挂新连接** | 2/2 `code=200` |
| watchdog | CONFIRMED（SSH/LAN 全程保活） |

**状态页 RPC 耗时**（优化前 → 后）：

| RPC | 优化前 | 优化后 |
| --- | --- | --- |
| `get_status` | 220ms | 60ms |
| `get_versions` | 625ms | ~105ms（mtime 缓存生效；rpcd 冷启 64ms） |
| `get_health` | 189ms | 105ms |

前端首屏从 status+versions+health+5×连通性+日志 ≈10 个串行 RPC 降为 status 1 个，其余 idle/低频执行；按钮操作不再被轮询饿死。

**CI/发版**：commit `867ce25` 已推送 `main`；gitleaks（必需检查）+ Build APK/IPK 两个 workflow 已触发（GitHub 侧排队中）。release 二进制本地 sha256 `65803c01…1c0f84`。

### 14.6 CI 正式包安装实机（2026-12-01 18:47）

此前 1.6.39/1.6.40/1.6.41 均为手动覆盖文件，apk 数据库仍停留在 `1.6.38-r1`。本次将 CI 正式产物正规安装：

| 项 | 值 |
| --- | --- |
| CI run | `46624560738`（workflow_dispatch, publish=true），`completed/success` |
| Release | `v1.6.41`，10 个包（6 apk + 4 ipk）+ sha256sums |
| 目标包 | `luci-app-flclash_1.6.41-r1_aarch64_cortex-a53_immortalwrt-snapshot.apk` |
| 包 sha256 | `7fca5d6ccc5ea7baa58a37925a0880412bfb6299e937301d2c747a5575c2eba6`（本地=release digest=设备上传后校验，三处一致） |
| 下载方式 | release asset 直链 502（对象存储链路受限），改用 GitHub API `GET /releases/assets/<id>` + `Accept: application/octet-stream`，走 api.github.com 成功 |

部署：备份配置+关键文件到 `/tmp/flclash_backup/pre_ci_1641_...`（8 文件 md5 校验，3.2M）→ SFTP 上传 → sha256 校验 OK → watchdog `--arm 120` → `apk add --allow-untrusted`（`1.6.38-r1 → 1.6.41-r1`，conffiles `/etc/config/flclash` 保留）→ `/etc/init.d/flclash restart` → 收敛验证 → watchdog `--ok`。

| 验证项 | 结果 |
| --- | --- |
| apk 数据库版本 | `V:1.6.41-r1` |
| apiVersion | 1.6.41 |
| 包内新文件生效 | status.js 15 处新逻辑命中、ucode 6 处缓存命中 |
| 代理收敛 | take=on / nft 4 链 / DNS 127.0.0.1#1053 |
| 本机代理 | 200 |
| **下挂设备（netns 192.168.10.99）代理** | `code=200 ip=198.18.0.7 t=0.84s` |
| **下挂设备 DNS** | www.google.com → 198.18.0.4（fake-ip） |
| 状态页 RPC | get_status 105ms / get_versions 110ms / get_health 105ms |
| 保活红线 | SSH 22、br-lan 192.168.10.1 不变，watchdog CONFIRMED |

## 十五、发版 1.6.43：版本提升 → CI 编译 → 实机部署（2026-12-02）

| 项 | 值 |
| --- | --- |
| 提交 | `04282448e86d4133d9a64d2b2fd60c9b7c6b9abe`（chore: bump version to 1.6.43） |
| 版本同步 | Makefile / Cargo.toml / Cargo.lock / compat.js / README 五处 `1.6.42 → 1.6.43` |
| CI | run `46691806358`（push 触发）completed / success；gitleaks run `46691806390` success |
| Release | `v1.6.43`，10 个包 + `sha256sums.txt` |
| 目标包 | `luci-app-flclash_1.6.43-r1_aarch64_cortex-a53_immortalwrt-snapshot.apk`，32,214,300 B，sha256 `b2c6258cb92e9dd0541ee02b5d211e500440734751d0bdcae026b18ebf3f2be5` |
| 备份 | `/tmp/flclash_backup/pre_ci_1643_20261202_003412/plugin.tar.gz`，6,010,626 B，1.37 s，md5 `8e88ea17bb2f4b9971c66d5c9d0687b4`，sha256 `b54d36dd7fe53b2aff0ad15467821e2b2b224fc6eb07059213234c6f87a91750` |

部署：SFTP 上传校验 sha256（本地 / release / 设备三处一致）→ watchdog `--arm 240 --backup <restore 目录> --mode off` → `apk add --allow-untrusted`（`1.6.36-r1 → 1.6.43-r1`）→ `/etc/init.d/flclash restart` → 验证 → `--ok`。

| 验证项 | 结果 |
| --- | --- |
| apk 数据库版本 | `V:1.6.43-r1` |
| apiVersion | `1.6.43` |
| 静态资源 | `index.html` 版本戳 `1.6.43-r1`，5 个 LuCI 视图版本化副本已更新 |
| 配置保持 | `proxy.enabled=0`、`mode=off` 未变 |
| 保活 | SSH ×3 新连接通过；watchdog `CONFIRMED`，日志 `ROLLBACK=0` |
