/* View: DNS 引擎 — the plugin's only DNS configuration surface.
 *
 * Every DNS decision (dnsmasq hand-off, split, cache, rules, ad blocking,
 * ECS, failover, audit) runs in the Rust/Tokio dnsengine inside flclash-api.
 * The sing-box core keeps only its fake-ip synthesizer role; its DNS block is
 * generated from the same settings shown here (the engine mirrors changes into
 * config.yaml and reloads the core), so there is no separate "DNS advanced"
 * page anymore.
 */
(function () {
  'use strict';

  const ui = window.FlClashUI;
  const icon = window.FlClashIcons.svg;

  const CATEGORIES = [
    ['rule_domestic', '国内规则源', '命中走国内分组；留空时由预设填充'],
    ['rule_foreign', '国外规则源', '命中走国外分组（sing-box 内核 / 国外 DNS）'],
    ['rule_block', '屏蔽规则源', '命中返回 NODATA（空 NOERROR，60 秒负缓存）；手动列表始终生效'],
    ['rule_adblock', '广告规则源', '仅在“广告屏蔽”开启时生效；预设拦截源也受广告屏蔽开关控制']
  ];

  const PRESET_URLS = {
    loyalsoldier: {
      rule_domestic: ['https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/direct.txt'],
      rule_foreign: ['https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/proxy.txt'],
      rule_block: [],
      rule_adblock: []
    },
    full: {
      rule_domestic: ['https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/direct.txt'],
      rule_foreign: ['https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/proxy.txt'],
      rule_block: ['https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/reject.txt'],
      rule_adblock: []
    },
    plus: {
      rule_domestic: ['https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/direct.txt', 'https://raw.githubusercontent.com/NSZA156/surge-geox-rules/release/geo/geosite/cn.conf'],
      rule_foreign: ['https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/proxy.txt'],
      rule_block: ['https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/reject.txt'],
      rule_adblock: []
    },
    none: { rule_domestic: [], rule_foreign: [], rule_block: [], rule_adblock: [] }
  };

  function dnsEngine(ctx) {
    const api = ctx.api;
    const root = document.createElement('div');
    root.className = 'view page';

    let status = {};
    let queries = [];
    let filter = '';
    let queryLimit = 60;
    let formLoaded = false;
    let formDirty = false;
    let inflight = false;

    const toggles = ['split', 'block_qtypes', 'block_aaaa', 'block_ads', 'prefer_v4'];

    root.innerHTML =
      '<div class="page-toolbar">' +
        '<div class="search">' + icon('search', 16) +
          '<input class="input" type="search" placeholder="过滤域名 / 客户端 / 上游" aria-label="过滤 DNS 查询">' +
        '</div>' +
        '<button class="btn" data-act="refresh" type="button">' + icon('refresh', 16) + '刷新</button>' +
        '<button class="btn" data-act="flush" type="button">清空缓存</button>' +
        '<button class="btn" data-act="reload" type="button">重载引擎</button>' +
        '<button class="btn is-primary" data-act="rules" type="button">更新规则</button>' +
      '</div>' +

      '<section class="card"><div class="card-head"><span class="glyph" data-icon="dashboard"></span>' +
        '<span class="card-title">运行概览</span></div><div data-role="summary"></div></section>' +

      '<section class="card"><div class="card-head"><span class="glyph" data-icon="split"></span>' +
        '<span class="card-title">分流与上游</span></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">启用分流域名解析</div>' +
          '<div class="row-desc">国内与私有域名使用国内 DNS，其余走国外；关闭后所有域名都问国内。</div></div>' +
          '<span data-role="toggle-split"></span></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">分流模式</div>' +
          '<div class="row-desc">compat：列表外先问国内，答案无地址或全为非 CN 地址时改走国外；safe：列表外直接走国外。</div></div>' +
          '<select class="input" data-role="engine_mode" style="max-width:220px">' +
            '<option value="compat">兼容（compat）</option><option value="safe">安全（safe）</option></select></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">内核 DNS 模式</div>' +
          '<div class="row-desc">Fake-IP 已禁用；sing-box 固定使用 Redir-Host（真实 IP），避免核心重启后残留合成地址。</div></div></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">国外上游</div>' +
          '<div class="row-desc">core：经 sing-box DNS 解析，保留代理分流；direct：直接使用国外 DNS 列表。</div></div>' +
          '<select class="input" data-role="foreign_via" style="max-width:220px">' +
            '<option value="core">sing-box 内核</option><option value="direct">国外 DNS 列表</option></select></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">国内 DNS 服务器</div>' +
          '<div class="row-desc">每行一个地址，支持 udp:// tcp:// tls:// https:// 或纯 IP。</div></div></div>' +
        '<textarea class="input dns-area" data-role="domestic_dns" rows="3" spellcheck="false"></textarea>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">国外 DNS 服务器</div>' +
          '<div class="row-desc">核心不可用或 foreign_via=direct 时使用。</div></div></div>' +
        '<textarea class="input dns-area" data-role="foreign_dns" rows="3" spellcheck="false"></textarea>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">Bootstrap DNS</div>' +
          '<div class="row-desc">纯 IP，用于解析 DoH/DoT 主机名，避免解析回环。</div></div></div>' +
        '<textarea class="input dns-area" data-role="bootstrap_dns" rows="2" spellcheck="false"></textarea>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">节点域名默认 DNS（proxy-server-nameserver）</div>' +
          '<div class="row-desc">按顺序优先解析：首个上游单独优先尝试，超时后其余上游并发兜底。直连走国内 DNS，不进代理，避免循环依赖；各机场下发的专用解析器互相隔离，仅解析当前机场节点域名。机场未下发时使用此列表（留空则用国内 DNS）。</div>' +
          '<div class="dns-psn" data-role="airport-psn"></div></div></div>' +
        '<textarea class="input dns-area" data-role="proxy_dns" rows="2" spellcheck="false" placeholder="留空则使用国内 DNS，如 https://223.5.5.5/dns-query"></textarea>' +

        '<div class="settings-row"><div class="row-copy"><div class="row-title">EDNS Client Subnet</div>' +
          '<div class="row-desc">仅作用于国外查询，例如 2408:8888::8/56；留空关闭。</div></div>' +
          '<input class="input" data-role="ecs" placeholder="2408:8888::8/56" style="max-width:210px"></div>' +
      '</section>' +

      '<section class="card"><div class="card-head"><span class="glyph" data-icon="tune"></span>' +
        '<span class="card-title">引擎行为</span></div>' +
        '<div class="settings-row"><label class="row-copy" for="de-cache"><div class="row-title">缓存条数</div>' +
          '<div class="row-desc">每条约 200–400 字节。</div></label>' +
          '<input class="input" id="de-cache" data-role="cache_size" type="number" min="64" max="500000" style="max-width:150px"></div>' +
        '<div class="settings-row"><label class="row-copy" for="de-lazy"><div class="row-title">乐观缓存（秒）</div>' +
          '<div class="row-desc">过期后先返回旧应答并在后台刷新；0 关闭。上限 120 秒，防止失效 CDN IP 长期驻留。</div></label>' +
          '<input class="input" id="de-lazy" data-role="cache_lazy_ttl" type="number" min="0" max="120" style="max-width:150px"></div>' +
        '<div class="settings-row"><label class="row-copy" for="de-conc"><div class="row-title">并发上游数</div>' +
          '<div class="row-desc">同组内并发查询的数量，最先返回的可用应答生效。</div></label>' +
          '<input class="input" id="de-conc" data-role="concurrent" type="number" min="1" max="4" style="max-width:110px"></div>' +
        '<div class="settings-row"><label class="row-copy" for="de-timeout"><div class="row-title">上游超时（毫秒）</div></label>' +
          '<input class="input" id="de-timeout" data-role="timeout_ms" type="number" min="300" max="10000" style="max-width:130px"></div>' +
        '<div class="settings-row"><label class="row-copy" for="de-learn"><div class="row-title">学习结果 TTL（秒）</div>' +
          '<div class="row-desc">compat 模式判定走国外后的记忆时长；0 关闭。</div></label>' +
          '<input class="input" id="de-learn" data-role="learn_ttl" type="number" min="0" style="max-width:150px"></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">屏蔽 SOA/PTR/HTTPS 查询</div></div>' +
          '<span data-role="toggle-block_qtypes"></span></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">屏蔽 AAAA 查询</div>' +
          '<div class="row-desc">纯 IPv4 网络可开启。</div></div><span data-role="toggle-block_aaaa"></span></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">启用广告屏蔽</div>' +
          '<div class="row-desc">广告规则源命中的域名返回 NXDOMAIN。</div></div><span data-role="toggle-block_ads"></span></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">IPv4 优先</div>' +
          '<div class="row-desc">存在 A 记录时 AAAA 返回空应答。</div></div><span data-role="toggle-prefer_v4"></span></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">保存</div>' +
          '<div class="row-desc">写入 UCI 后约 2 秒内热生效；内核 DNS 变更会自动同步并重载内核。</div></div>' +
          '<button class="btn is-primary" data-act="save" type="button">保存设置</button></div>' +
      '</section>' +

      '<section class="card"><div class="card-head"><span class="glyph" data-icon="rules"></span>' +
        '<span class="card-title">规则订阅</span></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">预设</div>' +
          '<div class="row-desc">预设只填充留空的类别，手动填写的类别优先；更新后自动下载。</div></div>' +
          '<select class="input" data-role="rule_preset" style="max-width:320px">' +
            '<option value="loyalsoldier">默认：国内 + 国外（Surge rules）</option>' +
            '<option value="full">国内 + 国外 + 屏蔽（屏蔽需开启广告屏蔽）</option>' +
            '<option value="plus">国内双源并集 + 国外（屏蔽需开启广告屏蔽）</option>' +
            '<option value="none">不启用预设</option></select></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">自动更新间隔（小时）</div>' +
          '<div class="row-desc">到期后自动拉取；也可随时点“更新规则”。</div></div>' +
          '<input class="input" data-role="rule_update_hours" type="number" min="1" max="168" style="max-width:110px"></div>' +
        CATEGORIES.map(function (item) {
          return '<div class="settings-row"><div class="row-copy"><div class="row-title">' + ui.esc(item[1]) + '</div>' +
            '<div class="row-desc">' + ui.esc(item[2]) + '</div>' +
            '<div class="row-desc" data-role="preset-hint-' + item[0] + '" style="color:var(--primary);margin-top:2px;word-break:break-all"></div></div></div>' +
            '<textarea class="input dns-area" data-role="' + item[0] + '" rows="2" spellcheck="false" ' +
            'placeholder="https://example.com/list.txt"></textarea>';
        }).join('') +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">规则状态</div>' +
          '<div class="row-desc" data-role="rule-update-state">—</div></div>' +
          '<button class="btn" data-act="rules2" type="button">立即更新</button></div>' +
      '</section>' +

      '<section class="card"><div class="card-head"><span class="glyph" data-icon="search"></span>' +
        '<span class="card-title">手动解析</span></div>' +
        '<div class="settings-row" data-role="resolve-controls"></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title" data-role="resolve-result">尚未查询</div></div></div>' +
      '</section>' +

      '<section class="card"><div class="card-head"><span class="glyph" data-icon="dns"></span>' +
        '<span class="card-title">上游与规则源</span></div><div data-role="sources"></div></section>' +

      '<section class="card is-flush"><div class="card-head"><span class="glyph" data-icon="dns"></span>' +
        '<span class="card-title">最近查询</span></div>' +
        '<div class="table-wrap is-scrollable dns-engine-q-wrap" data-role="queries"></div></section>';

    window.FlClashIcons.mount(root);

    const summary = ui.$('[data-role="summary"]', root);
    const sources = ui.$('[data-role="sources"]', root);
    const queryBox = ui.$('[data-role="queries"]', root);
    const searchInput = ui.$('[type="search"]', root);
    const ruleState = ui.$('[data-role="rule-update-state"]', root);

    function field(name) { return ui.$('[data-role="' + name + '"]', root); }
    function lines(node) {
      return String(node && node.value || '').split('\n').map(function (line) { return line.trim(); }).filter(Boolean);
    }
    function joined(values) { return (values || []).join('\n'); }
    function chip(text, tone) { return '<span class="chip ' + (tone || 'chip-plain') + '">' + ui.esc(text) + '</span>'; }

    function psnListHtml(urls) {
      return '<div class="dns-psn-list">' + (urls || []).map(function (url) {
        return '<code class="dns-psn-url" title="' + ui.esc(url) + '">' + ui.esc(url) + '</code>';
      }).join('') + '</div>';
    }

    function noticeHtml(text, kind) {
      const lines = String(text || '').split(/;\s+/).map(function (line) { return line.trim(); }).filter(Boolean);
      if (!lines.length) return '';
      return '<div class="dns-notice' + (kind === 'error' ? ' is-error' : '') + '">' +
        lines.map(function (line) { return '<div>' + ui.esc(line) + '</div>'; }).join('') + '</div>';
    }

    /* colClasses (optional): per-column class names. Phones hide every
     * column marked c-opt (see app.css) instead of letting nine nowrap
     * columns squeeze each other into three-character ellipses. */
    function table(headers, rows, emptyText, colClasses) {
      if (!rows.length) return ui.empty(emptyText || '暂无数据', 'dns');
      function classes(index) {
        return (index === 0 ? 'muted ' : '') + ((colClasses && colClasses[index]) || '');
      }
      return '<div class="table-wrap sources-inner"><table class="data">' +
        '<thead><tr>' +
        headers.map(function (head, index) {
          const cls = ((colClasses && colClasses[index]) || '').trim();
          return '<th' + (cls ? ' class="' + cls + '"' : '') + '>' + ui.esc(head) + '</th>';
        }).join('') +
        '</tr></thead><tbody>' + rows.map(function (cells) {
          return '<tr>' + cells.map(function (cell, index) {
            const cls = classes(index).trim();
            return '<td' + (cls ? ' class="' + cls + '"' : '') + '>' + cell + '</td>';
          }).join('') + '</tr>';
        }).join('') + '</tbody></table></div>';
    }

    function renderQueryTable() {
      if (!queries.length) {
        return ui.empty('暂无 DNS 查询记录', 'dns');
      }
      const mobile = window.innerWidth <= 620;
      const slice = mobile ? queries.slice(0, queryLimit) : queries;
      const tableHtml = '<table class="data dq-table">' +
        '<thead><tr><th>时间</th><th>客户端</th><th>域名</th><th>类型</th><th>路径</th><th>规则</th><th>上游</th><th class="num">耗时</th><th>答案</th></tr></thead><tbody>' +
        slice.map(function (row) {
          const answer = (row.answers && row.answers.length)
            ? row.answers.join(', ')
            : (row.rcode === 3 ? 'NXDOMAIN' : (row.rcode === 2 ? 'SERVFAIL' : '—'));
          const cached = row.cached ? '<span class="cached-tag">' + (row.stale ? '旧缓存' : '缓存') + '</span> ' : '';
          const groupText = row.group === 'direct' ? '直连' : (row.group === 'proxy' ? '代理' : (row.group === 'block' ? '屏蔽' : '错误'));
          const groupTone = row.group === 'proxy' ? ' is-primary' : (row.group === 'direct' ? ' is-ok' : (row.group === 'block' ? ' is-warn' : ''));
          return '<tr>' +
            '<td class="dq-time muted">' + ui.esc(ui.clock(row.ts || 0)) + '</td>' +
            '<td class="dq-client" title="' + ui.esc(row.client || '') + '">' + ui.esc(row.client || '—') + '</td>' +
            '<td class="dq-domain dns-domain" title="' + ui.esc(row.domain || '') + '"><span class="dns-domain">' + ui.esc(row.domain || '—') + '</span></td>' +
            '<td class="dq-type"><span class="chip chip-plain">' + ui.esc(row.qtype || '—') + '</span></td>' +
            '<td class="dq-group"><span class="chip chip-plain' + groupTone + '">' + groupText + '</span></td>' +
            '<td class="dq-rule muted" title="' + ui.esc(row.rule || '') + '">' + ui.esc(row.rule || '—') + '</td>' +
            '<td class="dq-upstream muted" title="' + ui.esc(row.upstream || '') + '"><code>' + ui.esc(row.upstream || '—') + '</code></td>' +
            '<td class="dq-latency num">' + (row.latency_ms || 0) + ' ms</td>' +
            '<td class="dq-answer" title="' + ui.esc(answer) + '"><span class="dq-answer-text">' + cached + ui.esc(answer) + '</span></td>' +
          '</tr>';
        }).join('') + '</tbody></table>';
      if (!mobile) return tableHtml;
      return tableHtml + '<div class="table-more-bar"><span>已显示 ' + slice.length + ' / ' + queries.length + ' 条</span>' +
        (queries.length > slice.length ? '<button class="btn is-sm" data-act="more-queries" type="button">显示更多</button>' : '') + '</div>';
    }

    function renderToggles() {
      if (formDirty) return;
      const cfg = status.settings || {};
      toggles.forEach(function (key) {
        const slot = field('toggle-' + key);
        if (!slot) return;
        slot.innerHTML = ui.switchHtml(key, !!cfg[key], key);
        ui.$('.switch', slot).addEventListener('click', function () {
          formDirty = true;
          ui.setSwitch(this, !this.classList.contains('is-on'));
        });
      });
    }

    function renderSummary() {
      const cfg = status.settings || {};
      const cache = status.cache || {};
      const audit = status.audit || {};
      const rules = status.rules || {};
      const update = status.rule_update || {};
      const hitRate = Math.round((cache.hit_rate || 0) * 1000) / 10;
      const rows = [
        ['运行状态', status.running ? '运行中' : '未运行'],
        ['监听', status.listen || '—'],
        ['内核 DNS', (cfg.core_mode || '—') + ' · ' + (cfg.mode || '—') + ' / ' + (cfg.foreign_via || '—')],
        ['缓存', (cache.entries || 0) + ' / ' + (cache.capacity || 0) + ' · 命中 ' + hitRate + '%'],
        ['查询', String(audit.total || 0) + ' · 直连 ' + (audit.domestic || 0) + ' · 代理 ' + (audit.foreign || 0)],
        ['屏蔽 / 失败', (audit.blocked || 0) + ' / ' + (audit.failed || 0)],
        ['规则条目', (rules.domestic || 0) + ' / ' + (rules.foreign || 0) + ' / ' + (rules.block || 0) + ' / ' + (rules.adblock || 0)],
        ['CN 网段', String(rules.cn_ips || 0)],
        ['学习记录', String(status.learned || 0)],
        ['运行时长', ui.duration(status.uptime_seconds || 0)]
      ];
      summary.innerHTML = rows.map(function (row) {
        return '<div class="kv"><span class="k">' + ui.esc(row[0]) + '</span><span class="v">' + ui.esc(row[1]) + '</span></div>';
      }).join('') +
        (status.last_error
          ? '<div class="settings-row"><div class="row-copy"><div class="row-title">最近错误</div>' +
            noticeHtml(status.last_error, 'error') + '</div></div>'
          : '');
      ruleState.innerHTML = update.running ? '正在更新…' :
        (update.error ? '上次更新失败：' + noticeHtml(update.error) :
          (update.last ? ('上次更新：' + ui.clock(update.last)) : '尚未更新'));
    }

    function renderAirportPsn() {
      const psnBox = field('airport-psn');
      if (!psnBox) return;
      const ap = (status.settings && status.settings.airport_proxy_dns) || [];
      const key = ap.join('\n');
      if (psnBox.getAttribute('data-psn-key') === key) return;
      psnBox.setAttribute('data-psn-key', key);
      if (ap.length) {
        psnBox.innerHTML = '<div class="dns-psn-head">' +
          '<span class="dns-psn-badge">机场下发 · 直连隔离</span>' +
          '<span class="dns-psn-meta">共 ' + ap.length + ' 个 · 仅解析当前机场节点域名</span>' +
          '</div>' + psnListHtml(ap);
      } else {
        psnBox.innerHTML = '<div class="dns-psn-empty">当前订阅未下发专用解析器，将使用下方默认设置（留空则走国内 DNS）</div>';
      }
    }

    function paintPresetHints() {
      const presetName = field('rule_preset').value || 'loyalsoldier';
      const backendPresets = (status.settings && status.settings.preset_rules) || {};
      const map = PRESET_URLS[presetName] || PRESET_URLS.none;
      const adsOn = !!(status.settings && status.settings.block_ads);
      CATEGORIES.forEach(function (item) {
        const key = item[0];
        const shortKey = key.replace('rule_', '');
        let urls = (presetName === (status.settings && status.settings.rule_preset) && Array.isArray(backendPresets[shortKey]))
          ? backendPresets[shortKey]
          : (map[key] || []);
        if (key === 'rule_block' && !urls.length && (map[key] || []).length) {
          urls = map[key];
        }
        const ta = field(key);
        const hint = field('preset-hint-' + key);
        const custom = ta && ta.value.trim().length > 0;
        const blockGated = key === 'rule_block' && !custom && urls.length && !adsOn;
        if (ta) {
          ta.placeholder = urls.length ? ('当前预设生效：\n' + urls.join('\n')) : 'https://example.com/list.txt';
        }
        if (hint) {
          if (custom) {
            hint.textContent = '已使用上方自定义列表（覆盖预设）';
            hint.style.color = 'var(--muted)';
          } else if (blockGated) {
            hint.textContent = '预设拦截源需开启“广告屏蔽”后生效：' + urls.join(' ');
            hint.style.color = 'var(--muted)';
          } else if (urls.length) {
            hint.innerHTML = '<div class="dns-preset-caption">当前预设生效</div>' + psnListHtml(urls);
            hint.style.color = '';
          } else {
            hint.textContent = '';
          }
        }
      });
    }

    function fillForm() {
      if (formLoaded || formDirty) return;
      const cfg = status.settings || {};
      field('engine_mode').value = cfg.mode === 'safe' ? 'safe' : 'compat';
      field('foreign_via').value = cfg.foreign_via === 'direct' ? 'direct' : 'core';
      field('domestic_dns').value = joined(cfg.domestic);
      field('foreign_dns').value = joined(cfg.foreign);
      field('bootstrap_dns').value = joined(cfg.bootstrap);
      field('proxy_dns').value = joined(cfg.proxy_dns);
      renderAirportPsn();
      field('ecs').value = cfg.ecs || '';
      field('cache_size').value = String(cfg.cache_size || 20000);
      field('cache_lazy_ttl').value = String(cfg.cache_lazy_ttl || 0);
      field('concurrent').value = String(cfg.concurrent || 2);
      field('timeout_ms').value = String(cfg.timeout_ms || 1800);
      field('learn_ttl').value = String(cfg.learn_ttl || 0);
      field('rule_preset').value = cfg.rule_preset || 'loyalsoldier';
      field('rule_update_hours').value = String(cfg.rule_update_hours || 12);
      CATEGORIES.forEach(function (item) { field(item[0]).value = joined(cfg[item[0]]); });
      paintPresetHints();
      formLoaded = true;
    }

    function renderSources() {
      const upstreams = [];
      ['domestic', 'foreign'].forEach(function (group) {
        (status[group] || []).forEach(function (item) {
          upstreams.push({ group: group, item: item });
        });
      });
      sources.innerHTML =
        '<div class="row-title" style="margin:12px 0 6px">上游</div>' +
        table(['组', '标签', '地址', '平均', '成功/失败', '最近错误'], upstreams.map(function (entry) {
          const item = entry.item;
          return [
            chip(entry.group === 'foreign' ? '代理' : '直连'),
            ui.esc(item.tag || '—'),
            '<code>' + ui.esc(item.addr || '—') + '</code>',
            String(item.avg_ms || 0) + ' ms',
            String(item.success || 0) + ' / ' + String(item.failure || 0),
            ui.esc(item.last_error || '—')
          ];
        }), '尚未配置上游', ['', '', '', '', 'c-opt', 'c-opt']) +
        '<div class="row-title" style="margin:14px 0 6px">规则源</div>' +
        table(['类型', 'URL', '条目', '更新时间', '错误'], (status.sources || []).map(function (item) {
          return [
            chip(item.category || '—'),
            '<code style="word-break:break-all">' + ui.esc(item.url || '—') + '</code>',
            String(item.rules || 0),
            item.updated ? ui.clock(item.updated) : '—',
            ui.esc(item.error || '—')
          ];
        }), '尚未配置在线规则源', ['', '', '', '', 'c-opt']);
    }

    function renderQueries() {
      queryBox.innerHTML = renderQueryTable();
    }

    queryBox.addEventListener('click', function (event) {
      const btn = event.target && event.target.closest ? event.target.closest('[data-act="more-queries"]') : null;
      if (!btn) return;
      queryLimit += 100;
      renderQueries();
    });

    function refresh() {
      if (inflight) return Promise.resolve();
      inflight = true;
      return Promise.all([
        api.dnsEngine(),
        api.dnsEngineQueries({ limit: 200, q: filter })
      ]).then(function (results) {
        status = results[0] || {};
        queries = (results[1] && results[1].queries) || [];
        renderSummary();
        renderAirportPsn();
        if (!formDirty) {
          renderToggles();
          fillForm();
        }
        renderSources();
        renderQueries();
      }).catch(function (error) {
        summary.innerHTML = '<div class="settings-row"><div class="row-copy"><div class="row-title">DNS 引擎不可用</div>' +
          '<div class="row-desc">' + ui.esc(error && error.message ? error.message : String(error)) + '</div></div></div>';
      }).then(function () { inflight = false; }, function () { inflight = false; });
    }

    function toast(message, ok) { ui.toast(message, ok ? 'ok' : 'error'); }

    function action(button, promise, message) {
      button.disabled = true;
      return Promise.resolve(promise).then(function () {
        toast(message, true);
        return refresh();
      }).catch(function (error) {
        toast('操作失败: ' + (error.message || error), false);
      }).then(function () { button.disabled = false; });
    }

    function save() {
      const splitNode = ui.$('[data-switch="split"]', root);
      const patch = {
        split: splitNode
          ? splitNode.classList.contains('is-on')
          : !!(status.settings && status.settings.split),
        engine_mode: field('engine_mode').value,
        foreign_via: field('foreign_via').value,
        domestic_dns: lines(field('domestic_dns')),
        foreign_dns: lines(field('foreign_dns')),
        bootstrap_dns: lines(field('bootstrap_dns')),
        proxy_dns: lines(field('proxy_dns')),
        ecs: field('ecs').value.trim(),
        cache_size: Number(field('cache_size').value || 20000),
        cache_lazy_ttl: Number(field('cache_lazy_ttl').value || 0),
        concurrent: Number(field('concurrent').value || 2),
        timeout_ms: Number(field('timeout_ms').value || 1800),
        learn_ttl: Number(field('learn_ttl').value || 0),
        rule_preset: field('rule_preset').value,
        rule_update_hours: Number(field('rule_update_hours').value || 12)
      };
      toggles.forEach(function (key) {
        const node = ui.$('[data-switch="' + key + '"]', root);
        if (node) patch[key] = node.classList.contains('is-on');
      });
      CATEGORIES.forEach(function (item) { patch[item[0]] = lines(field(item[0])); });
      return api.dnsEngineConfig(patch).then(function () {
        formLoaded = false;
        formDirty = false;
        toast('DNS 设置已保存', true);
        return new Promise(function (resolve) { window.setTimeout(resolve, 1200); }).then(refresh);
      }).catch(function (error) {
        toast('保存失败: ' + (error.message || error), false);
      });
    }

    ui.$('[data-act="refresh"]', root).addEventListener('click', function () { refresh(); });
    ui.$('[data-act="save"]', root).addEventListener('click', function () { save(); });
    ui.$('[data-act="flush"]', root).addEventListener('click', function () {
      action(this, api.dnsEngineFlush(), '缓存已清空');
    });
    ui.$('[data-act="reload"]', root).addEventListener('click', function () {
      formLoaded = false;
      action(this, api.dnsEngineReload(), '引擎已重载');
    });
    ['rules', 'rules2'].forEach(function (name) {
      ui.$('[data-act="' + name + '"]', root).addEventListener('click', function () {
        action(this, api.dnsEngineUpdateRules(), '规则更新已开始');
      });
    });

    root.addEventListener('input', function (event) {
      if (event.target !== searchInput) {
        formDirty = true;
        paintPresetHints();
      }
    });
    root.addEventListener('change', function (event) {
      if (event.target !== searchInput) {
        formDirty = true;
        paintPresetHints();
      }
    });

    searchInput.addEventListener('input', ui.debounce(function () {
      filter = searchInput.value.trim();
      refresh();
    }, 250));

    const resolveName = document.createElement('input');
    resolveName.className = 'input';
    resolveName.placeholder = 'example.com';
    const resolveType = document.createElement('select');
    resolveType.className = 'input';
    ['A', 'AAAA', 'CNAME', 'TXT', 'MX', 'NS', 'SRV', 'HTTPS'].forEach(function (type) {
      const option = document.createElement('option');
      option.value = type;
      option.textContent = type;
      resolveType.appendChild(option);
    });
    const resolveButton = document.createElement('button');
    resolveButton.type = 'button';
    resolveButton.className = 'btn is-primary';
    resolveButton.textContent = '查询';
    const controls = ui.$('[data-role="resolve-controls"]', root);
    controls.appendChild(resolveName);
    controls.appendChild(resolveType);
    controls.appendChild(resolveButton);
    const resolveResult = ui.$('[data-role="resolve-result"]', root);
    resolveButton.addEventListener('click', function () {
      const name = resolveName.value.trim();
      if (!name) { toast('请输入域名', false); return; }
      resolveButton.disabled = true;
      resolveResult.textContent = '查询中…';
      api.dnsEngineResolve(name, resolveType.value).then(function (result) {
        const answers = (result && result.answers && result.answers.length)
          ? result.answers.join(', ')
          : ((result && result.rcode === 3) ? 'NXDOMAIN' : '无记录');
        resolveResult.textContent = name + ' ' + resolveType.value + ' → ' + answers +
          ' · ' + ((result && result.group) || '—') +
          ' · ' + ((result && result.upstream) || '—') +
          ' · ' + String((result && result.elapsed_ms) || 0) + ' ms';
      }).catch(function (error) {
        resolveResult.textContent = '查询失败: ' + (error.message || error);
      }).then(function () { resolveButton.disabled = false; });
    });

    refresh();
    const timer = window.setInterval(function () {
      if (!document.hidden) refresh();
    }, 3000);
    if (ctx.onTeardown) ctx.onTeardown(function () { window.clearInterval(timer); });

    return root;
  }

  window.FlClashViews = window.FlClashViews || {};
  window.FlClashViews.dnsEngine = dnsEngine;
})();
