/* View: 规则 — live rule list from the core with search. */
(function () {
  'use strict';

  const ui = window.FlClashUI;
  const icon = window.FlClashIcons.svg;

  function rules(ctx) {
    const api = ctx.api;
    const root = document.createElement('div');
    root.className = 'view page';
    let keyword = '';
    let all = [];

    root.innerHTML =
      '<div class="page-toolbar">' +
        '<div class="search">' + icon('search', 16) + '<input class="input" type="search" placeholder="筛选规则或出口" aria-label="筛选规则"></div>' +
        '<button class="btn" data-act="reload" type="button">' + icon('refresh', 16) + '刷新</button>' +
      '</div>' +
      '<section class="card" data-role="geo-card">' +
        '<div class="card-head"><span class="glyph" data-icon="folder"></span><span class="card-title">GeoIP / GeoSite 规则集 (.srs)</span>' +
        '<span class="card-end"><button class="btn is-primary" data-act="geo-update" type="button">' + icon('sync', 15) + '立即更新</button></span></div>' +
        '<div data-role="geo-files"></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">自动更新 Geo 规则</div>' +
          '<div class="row-desc">后台定时检查并更新 geoip-cn.srs / geosite-cn.srs</div></div>' +
          '<button class="switch" role="switch" aria-checked="true" data-role="geo-auto" type="button"><span class="thumb"></span></button></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">自动更新间隔（小时）</div></div>' +
          '<input class="input input-num" type="number" min="1" max="168" data-role="geo-hours" value="24" style="max-width:110px"></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title">下载镜像前缀（可选）</div><div class="row-desc">例如 https://ghproxy.example/，留空使用内置镜像</div></div>' +
          '<div class="row" style="gap:8px;flex-wrap:nowrap"><input class="input" type="text" data-role="geo-mirror" placeholder="https://ghproxy.example/" style="max-width:220px">' +
          '<button class="btn" data-act="geo-save" type="button">保存</button></div></div>' +
      '</section>' +
      '<section class="card" data-role="dns-rules-card">' +
        '<div class="card-head"><span class="glyph" data-icon="dns"></span><span class="card-title">DNS 规则订阅</span>' +
        '<span class="card-end"><button class="btn" data-act="dns-goto" type="button">配置</button> ' +
          '<button class="btn" data-act="dns-update" type="button">' + icon('sync', 15) + '更新 DNS 规则</button></span></div>' +
        '<div class="settings-row"><div class="row-copy"><div class="row-title" data-role="dns-rules-title">读取中…</div>' +
          '<div class="row-desc" data-role="dns-rules-desc">—</div></div>' +
          '<span class="chip" data-role="dns-rules-chip">—</span></div>' +
      '</section>' +
      '<section class="card" data-role="providers-card" hidden>' +
        '<div class="card-head"><span class="glyph" data-icon="folder"></span><span class="card-title">规则提供者</span>' +
        '<span class="card-end"><span class="chip" data-role="pcount">0</span></span></div>' +
        '<div data-role="providers"></div>' +
      '</section>' +
      '<section class="card is-flush">' +
        '<div class="card-head"><span class="glyph" data-icon="split"></span><span class="card-title">规则</span>' +
        '<span class="card-end"><span class="chip is-primary" data-role="count">0</span></span></div>' +
        '<div class="table-wrap" data-role="table">' + ui.skeletonRows(8) + '</div>' +
      '</section>';

    const tableWrap = ui.$('[data-role="table"]', root);
    const countChip = ui.$('[data-role="count"]', root);

    function render() {
      const data = all.filter(function (rule) {
        if (!keyword) return true;
        return (rule.payload + ' ' + rule.proxy + ' ' + rule.type).toLowerCase().indexOf(keyword) !== -1;
      });
      countChip.textContent = all.length + (keyword ? ' / ' + data.length : '');
      if (!data.length) {
        tableWrap.innerHTML = ui.empty(all.length ? '没有匹配的规则' : '暂无规则(内核停止或未加载配置)', 'split');
        return;
      }
      tableWrap.innerHTML = '<table class="data"><thead><tr><th class="c-type">类型</th><th class="c-rule-main">规则</th><th class="c-out">出口</th></tr></thead><tbody>' +
        data.slice(0, 300).map(function (rule) {
          return '<tr><td class="c-type is-muted">' + ui.esc(rule.type || '-') + '</td>' +
            '<td class="c-rule-main" title="' + ui.esc(rule.payload || '') + '">' + ui.esc(rule.payload || '-') + '</td>' +
            '<td class="c-out"><span class="chip chip-plain">' + ui.esc(rule.proxy || '-') + '</span></td></tr>';
        }).join('') + '</tbody></table>' +
        (data.length > 300 ? '<div class="table-more">仅显示前 300 条,使用搜索缩小范围</div>' : '');
    }

    function load() {
      api.rules().then(function (data) {
        all = (data && data.rules) || [];
        render();
      }).catch(function (error) {
        all = [];
        render();
      });
    }

    ui.$('input', root).addEventListener('input', ui.debounce(function (event) {
      keyword = event.target.value.trim().toLowerCase();
      render();
    }, 150));

    ui.$('[data-act="reload"]', root).addEventListener('click', function () {
      load();
      loadGeo();
      loadDnsRules();
      ui.toast('规则已刷新');
    });

    const geoFilesBox = ui.$('[data-role="geo-files"]', root);
    const geoAutoBtn = ui.$('[data-role="geo-auto"]', root);
    const geoHoursInput = ui.$('[data-role="geo-hours"]', root);
    const geoMirrorInput = ui.$('[data-role="geo-mirror"]', root);

    geoAutoBtn.addEventListener('click', function () {
      ui.setSwitch(geoAutoBtn, !ui.isSwitchOn(geoAutoBtn));
    });

    function loadGeo() {
      if (!api.geoStatus) return;
      api.geoStatus().then(function (geo) {
        const files = (geo && geo.files) || [];
        geoFilesBox.innerHTML = files.map(function (f) {
          const ts = f.updated ? new Date(f.updated * 1000).toLocaleString() : '—';
          return '<div class="settings-row"><div class="row-copy"><div class="row-title is-file">' + ui.esc(f.name) + '</div>' +
            '<div class="row-desc">' + (f.bytes ? ui.bytes(f.bytes) : '0 B') + ' · 更新于 ' + ui.esc(ts) + '</div></div>' +
            '<span class="chip ' + (f.exists ? 'is-ok' : 'is-warn') + '">' + (f.exists ? '已就绪' : '缺失') + '</span></div>';
        }).join('');
        ui.setSwitch(geoAutoBtn, geo.autoUpdate !== false);
        geoHoursInput.value = String(geo.updateHours || 24);
        geoMirrorInput.value = geo.mirror || '';
      }).catch(function () {});
    }

    ui.$('[data-act="geo-save"]', root).addEventListener('click', function () {
      const btn = this;
      const hours = Number(geoHoursInput.value || 24);
      if (!Number.isInteger(hours) || hours < 1 || hours > 168) {
        ui.toast('更新间隔需在 1-168 小时之间', 'error');
        return;
      }
      btn.disabled = true;
      api.saveGeoConfig({
        autoUpdate: ui.isSwitchOn(geoAutoBtn),
        updateHours: hours,
        mirror: (geoMirrorInput.value || '').trim()
      }).then(function () {
        ui.toast('Geo 自动更新设置已保存', 'ok');
        loadGeo();
      }).catch(function (err) {
        ui.toast('保存失败: ' + (err.message || err), 'error');
      }).then(function () { btn.disabled = false; });
    });

    ui.$('[data-act="geo-update"]', root).addEventListener('click', function () {
      const btn = this;
      btn.disabled = true;
      btn.textContent = '更新中…';
      api.geoUpdate().then(function (reply) {
        if (reply && reply.taskId && ctx.comm) {
          return ctx.comm.waitTask(reply.taskId, 180000).then(function (task) {
            if (task && task.state === 'failed') throw new Error(task.error || '更新失败');
          });
        }
      }).then(function () {
        ui.toast('Geo 规则集已更新', 'ok');
        loadGeo();
      }).catch(function (err) {
        ui.toast('更新失败: ' + (err.message || err), 'error');
      }).then(function () {
        btn.disabled = false;
        btn.innerHTML = icon('sync', 15) + '立即更新';
      });
    });

    function loadDnsRules() {
      if (!api.dnsEngine) return;
      api.dnsEngine().then(function (data) {
        const cfg = (data && data.settings) || {};
        const counts = (data && data.rules) || {};
        const upd = (data && data.rule_update) || {};
        ui.$('[data-role="dns-rules-title"]', root).textContent =
          '预设：' + (cfg.rule_preset || 'loyalsoldier') + ' · 每 ' + (cfg.rule_update_hours || 12) + ' 小时自动更新';
        ui.$('[data-role="dns-rules-desc"]', root).textContent =
          '国内 ' + (counts.domestic || 0) + ' · 国外 ' + (counts.foreign || 0) +
          ' · 屏蔽 ' + (counts.block || 0) + ' · 广告 ' + (counts.adblock || 0);
        const chip = ui.$('[data-role="dns-rules-chip"]', root);
        chip.textContent = upd.running ? '更新中…' : (upd.error ? '上次失败' : (upd.last ? '已更新' : '就绪'));
        chip.className = 'chip ' + (upd.error ? 'is-warn' : 'is-ok');
      }).catch(function () {});
    }

    ui.$('[data-act="dns-goto"]', root).addEventListener('click', function () {
      ctx.navigate('dnsEngine');
    });
    ui.$('[data-act="dns-update"]', root).addEventListener('click', function () {
      const btn = this;
      btn.disabled = true;
      api.dnsEngineUpdateRules().then(function () {
        ui.toast('DNS 规则更新已开始', 'ok');
        window.setTimeout(loadDnsRules, 1500);
      }).catch(function (err) {
        ui.toast('更新失败: ' + (err.message || err), 'error');
      }).then(function () { btn.disabled = false; });
    });

    // Rule providers (mihomo). sing-box has no such API — the card stays
    // hidden rather than showing fake controls.
    const providersCard = ui.$('[data-role="providers-card"]', root);
    const providersBody = ui.$('[data-role="providers"]', root);
    const pcount = ui.$('[data-role="pcount"]', root);
    function loadProviders() {
      api.ruleProviders().then(function (data) {
        const items = (data && data.providers) || [];
        if (!items.length) { providersCard.hidden = true; return; }
        providersCard.hidden = false;
        pcount.textContent = String(items.length);
        providersBody.innerHTML = items.map(function (item) {
          const remote = item.vehicleType === 'HTTP';
          return '<div class="settings-row"><div class="row-copy">' +
            '<div class="row-title is-file">' + ui.esc(item.name) + '</div>' +
            '<div class="row-desc">' + ui.esc(item.behavior || '-') + ' · ' + ui.esc(item.ruleCount) + ' 条' +
            (item.updatedAt ? ' · ' + ui.esc(item.updatedAt.slice(0, 10)) : '') + '</div></div>' +
            (remote
              ? '<button class="btn" data-pupdate="' + ui.esc(item.name) + '" type="button">' + icon('refresh', 15) + '更新</button>'
              : '<span class="chip chip-plain">本地文件</span>') +
            '</div>';
        }).join('');
        ui.$$('[data-pupdate]', providersBody).forEach(function (button) {
          button.addEventListener('click', function () {
            button.disabled = true;
            api.updateRuleProvider(button.getAttribute('data-pupdate'))
              .then(function () { ui.toast('规则提供者已更新', 'ok'); loadProviders(); load(); })
              .catch(function (error) { ui.toast('更新失败: ' + error.message, 'error'); })
              .then(function () { button.disabled = false; });
          });
        });
      }).catch(function () { providersCard.hidden = true; });
    }

    load();
    loadGeo();
    loadDnsRules();
    loadProviders();
    return root;
  }

  window.FlClashViews = window.FlClashViews || {};
  window.FlClashViews.rules = rules;
})();
