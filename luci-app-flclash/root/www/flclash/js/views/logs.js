/* View: 日志 — live core log with level filter, pause and export. */
(function () {
  'use strict';

  const ui = window.FlClashUI;
  const icon = window.FlClashIcons.svg;

  function logs(ctx) {
    const root = document.createElement('div');
    root.className = 'view page';
    let level = '';
    let source = '';
    let category = '';
    let keyword = '';
    let paused = false;

    root.innerHTML =
      '<div class="log-controls">' +
        '<div class="log-controls-main">' +
          '<div class="search">' + icon('search', 16) +
            '<input class="input" type="search" data-role="search" placeholder="搜索日志内容" aria-label="搜索日志">' +
          '</div>' +
          '<div class="grow"></div>' +
          '<button class="btn" data-act="pause" type="button">' + icon('pause', 16) + '暂停</button>' +
          '<button class="btn is-ghost" data-act="export" type="button">' + icon('down', 16) + '导出</button>' +
        '</div>' +
        '<div class="log-controls-chips">' +
          '<div class="seg-chips" data-role="levels"></div>' +
          '<div class="seg-chips" data-role="sources"></div>' +
          '<div class="seg-chips" data-role="categories"></div>' +
        '</div>' +
      '</div>' +
      '<div class="log-list" data-role="list"></div>';

    const list = ui.$('[data-role="list"]', root);
    const search = ui.$('[data-role="search"]', root);
    const LOG_LEVEL_LABEL = { error: 'ERROR', warning: 'WARN', warn: 'WARN', info: 'INFO', debug: 'DEBUG' };
    const levels = [['', '全部'], ['info', 'INFO'], ['warning', 'WARN'], ['error', 'ERROR'], ['debug', 'DEBUG']];
    const bar = ui.$('[data-role="levels"]', root);
    const sources = ui.$('[data-role="sources"]', root);
    const sourceList = [['', '全部来源'], ['profile', '订阅更新'], ['geo', 'Geo 更新']];
    // Core-log categories assigned by the backend. Filtering by dial-ipv6
    // surfaces the exact field failure (all nodes timing out on IPv6 egress).
    const categoryList = [
      ['', '全部类型'], ['dial-ipv6', 'IPv6 连接'], ['dial-ipv4', 'IPv4 连接'],
      ['dns-ipv6', 'IPv6 DNS'], ['dns', 'DNS'], ['node-error', '节点异常']
    ];
    const catBar = ui.$('[data-role="categories"]', root);

    function renderCategories() {
      catBar.innerHTML = categoryList.map(function (item) {
        return '<button class="seg-chip' + (category === item[0] ? ' is-active' : '') + '" data-category="' + item[0] + '" type="button">' + item[1] + '</button>';
      }).join('');
      ui.$$('[data-category]', catBar).forEach(function (button) {
        button.addEventListener('click', function () {
          category = button.getAttribute('data-category');
          renderCategories();
          render(true);
        });
      });
    }

    function renderSources() {
      sources.innerHTML = sourceList.map(function (item) {
        return '<button class="seg-chip' + (source === item[0] ? ' is-active' : '') + '" data-source="' + item[0] + '" type="button">' + item[1] + '</button>';
      }).join('');
      ui.$$('[data-source]', sources).forEach(function (button) {
        button.addEventListener('click', function () {
          source = button.getAttribute('data-source');
          renderSources();
          render(true);
        });
      });
    }

    function renderLevels() {
      bar.innerHTML = levels.map(function (item) {
        return '<button class="seg-chip' + (level === item[0] ? ' is-active' : '') + '" data-level="' + item[0] + '" type="button">' + item[1] + '</button>';
      }).join('');
      ui.$$('[data-level]', bar).forEach(function (button) {
        button.addEventListener('click', function () {
          level = button.getAttribute('data-level');
          renderLevels();
          render(true);
        });
      });
    }

    function render(force) {
      if (paused && !force) return;
      const data = (ctx.state.logs || []).filter(function (item) {
        if (level) {
          const value = String(item.level || '').toLowerCase();
          const ok = level === 'warning'
            ? (value === 'warning' || value === 'warn')
            : value === level;
          if (!ok) return false;
        }
        if (source) {
          if (String(item.message || '').indexOf('[' + source + '.') < 0) return false;
        }
        if (category) {
          // category comes from classify_core_log() on the backend WS push.
          if (String(item.category || '') !== category) return false;
        }
        if (keyword) {
          const hay = (String(item.message || '') + ' ' + String(item.level || '') + ' ' +
            String(item.category || '')).toLowerCase();
          if (hay.indexOf(keyword) < 0) return false;
        }
        return true;
      });
      if (!data.length) { list.innerHTML = ui.empty('暂无日志', 'logs'); return; }
      const atTop = list.scrollTop < 40;
      /* Enough tail to contain a full crash dump; export below writes all of
       * ctx.state.logs so a copy is never limited by the rendered window.
       * Newest first, so a fresh line is visible without scrolling. */
      list.innerHTML = data.slice(-4000).reverse().map(function (item) {
        const raw = String(item.level || 'info').toLowerCase();
        const value = raw === 'warn' ? 'warning' : raw;
        const label = LOG_LEVEL_LABEL[value] || value.toUpperCase();
        return '<div class="log-line is-' + ui.esc(value) + '">' +
          '<span class="log-time">' + ui.esc(ui.dateTime(item.time)) + '</span>' +
          '<span class="log-level ' + ui.esc(value) + '" title="' + ui.esc(label) + '">' + ui.esc(label) + '</span>' +
          '<span class="log-msg">' + ui.esc(item.message) + '</span></div>';
      }).join('');
      if (atTop || force) list.scrollTop = 0;
    }

    search.addEventListener('input', function () {
      keyword = String(search.value || '').trim().toLowerCase();
      render(true);
    });

    ui.$('[data-act="pause"]', root).addEventListener('click', function () {
      paused = !paused;
      this.classList.toggle('is-primary', paused);
      this.innerHTML = icon(paused ? 'play' : 'pause', 16) + (paused ? '继续' : '暂停');
      if (!paused) render(true);
    });

    ui.$('[data-act="export"]', root).addEventListener('click', function () {
      const text = (ctx.state.logs || []).map(function (item) {
        return ui.dateTime(item.time) + ' [' + item.level + '] ' + item.message;
      }).join('\n');
      const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
      const link = document.createElement('a');
      link.href = URL.createObjectURL(blob);
      link.download = 'flclash-logs.txt';
      link.click();
      window.setTimeout(function () { URL.revokeObjectURL(link.href); }, 2000);
    });

    renderLevels();
    renderSources();
    renderCategories();
    render(true);
    ctx.onLogs = function () { render(false); };
    /* Log lines arrive as `logs.append` events; the snapshot poll behind
     * `watch` only repairs gaps after a reconnect. */
    const off = ctx.watch('logs', function () { render(false); });
    if (ctx.onTeardown) ctx.onTeardown(off);
    return root;
  }

  window.FlClashViews = window.FlClashViews || {};
  window.FlClashViews.logs = logs;
})();
