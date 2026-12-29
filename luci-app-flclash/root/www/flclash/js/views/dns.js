/* View: DNS 查询 — live resolver audit log.
 *
 * Data source: the native Rust/Tokio DNS engine keeps a bounded in-memory
 * audit ring and GET /dns/queries returns it in this view's historical row
 * shape. The manual resolver in the toolbar goes through the same engine
 * pipeline (split + cache + rules), so it shows up here too.
 */
(function () {
  'use strict';

  const ui = window.FlClashUI;
  const icon = window.FlClashIcons.svg;

  const TABS = ['全部', 'A', 'AAAA', '代理', '其他', '直连', '缓存'];

  function dnsQuery(ctx) {
    const api = ctx.api;
    const root = document.createElement('div');
    root.className = 'view page';
    let tab = '全部';
    let keyword = '';
    let rows = [];
    let mobileLimit = 60;

    root.innerHTML =
      '<div class="page-toolbar dns-query-toolbar">' +
        '<div class="search">' + icon('search', 16) +
          '<input class="input" type="search" placeholder="过滤域名 / IP / 上游" aria-label="过滤 DNS 查询">' +
        '</div>' +
        '<div class="resolve-bar">' +
          '<input class="input dns-resolve-input" data-role="resolve-name" type="text" placeholder="手动查询域名">' +
          '<select class="select dns-resolve-type" data-role="resolve-type" aria-label="记录类型">' +
            '<option value="A">A</option><option value="AAAA">AAAA</option>' +
            '<option value="CNAME">CNAME</option><option value="TXT">TXT</option></select>' +
          '<button class="btn is-primary" data-act="resolve" type="button">' + icon('bolt', 16) + '查询</button>' +
        '</div>' +
      '</div>' +
      '<div class="dns-note">数据来自原生 DNS 引擎的查询审计（内存环形缓冲，约 4000 条）；「发起」= 本次解析实际使用的路径（直连 / 代理 / 屏蔽）。</div>' +
      '<div class="seg-chips dns-tabs" data-role="tabs" role="tablist" aria-label="过滤"></div>' +
      '<section class="card is-flush dns-query-card"><div class="table-wrap is-scrollable dns-query-wrap" data-role="table"></div></section>';

    const search = ui.$('[type="search"]', root);
    const tabsBar = ui.$('[data-role="tabs"]', root);
    const table = ui.$('[data-role="table"]', root);

    function rowsOf() {
      return rows.filter(function (row) {
        if (tab === 'A' || tab === 'AAAA') {
          if ((row.qtype || '') !== tab) return false;
        } else if (tab === '缓存') {
          if (!row.cached) return false;
        } else if (tab !== '全部') {
          if ((row.origin || '') !== tab) return false;
        }
        if (!keyword) return true;
        const hay = ((row.domain || '') + ' ' + (row.result || '') + ' ' + (row.source || '')).toLowerCase();
        return hay.indexOf(keyword.toLowerCase()) !== -1;
      });
    }

    function renderTabs() {
      tabsBar.innerHTML = TABS.map(function (label) {
        return '<button class="seg-chip' + (tab === label ? ' is-active' : '') +
          '" data-tab="' + label + '" type="button" role="tab" aria-selected="' + (tab === label) + '">' +
          label + '</button>';
      }).join('');
      ui.$$('[data-tab]', tabsBar).forEach(function (button) {
        button.addEventListener('click', function () {
          tab = button.getAttribute('data-tab');
          mobileLimit = 60;
          renderTabs();
          renderRows();
        });
      });
    }

    function renderRows() {
      const list = rowsOf();
      if (!list.length) {
        const proxyOff = ctx.state.status && ctx.state.status.proxyMode === 'off';
        table.innerHTML = ui.empty(
          proxyOff
            ? '暂无 DNS 查询记录 — 当前透明代理已关闭（局域网 DNS 未接入引擎）；可使用上方手动查询或开启透明代理'
            : '暂无 DNS 查询记录 — 有新的 DNS 请求经过引擎后会实时显示',
          'dns'
        );
        return;
      }
      const mobile = window.innerWidth <= 620;
      const slice = mobile ? list.slice(0, mobileLimit) : list;
      table.innerHTML = '<table class="data dns-table"><thead><tr>' +
          '<th class="c-dns-time c-opt">时间</th><th class="c-dns-domain">域名</th><th class="c-dns-type">类型</th><th class="c-dns-origin c-opt">发起</th><th class="c-dns-result">结果</th><th class="c-dns-source c-opt">来源</th><th class="c-dns-elapsed num">耗时</th>' +
        '</tr></thead><tbody>' +
        slice.map(function (row) {
          const cached = row.cached ? '<span class="cached-tag">缓存</span> ' : '';
          const fullResult = row.result || '—';
          const result = row.result ? ui.esc(row.result) : '—';
          return '<tr>' +
            '<td class="c-dns-time c-opt muted">' + ui.esc(ui.clock(row.time)) + '</td>' +
            '<td class="c-dns-domain dns-domain" title="' + ui.esc(row.domain) + '">' + ui.esc(row.domain) + '</td>' +
            '<td class="c-dns-type"><span class="chip chip-plain">' + ui.esc(row.qtype || '—') + '</span></td>' +
            '<td class="c-dns-origin c-opt"><span class="chip chip-plain">' + ui.esc(row.origin || '其他') + '</span></td>' +
            '<td class="c-dns-result" title="' + ui.esc(fullResult) + '"><div class="dns-result">' + cached + result + '</div></td>' +
            '<td class="c-dns-source c-opt muted dns-source" title="' + ui.esc(row.source || '') + '">' + ui.esc(row.source || '—') + '</td>' +
            '<td class="c-dns-elapsed num">' + (row.elapsed || 0) + ' ms</td>' +
          '</tr>';
        }).join('') + '</tbody></table>' +
        (mobile ? '<div class="table-more-bar"><span>已显示 ' + slice.length + ' / ' + list.length + ' 条</span>' +
          (list.length > slice.length ? '<button class="btn is-sm" data-act="more-dns" type="button">显示更多</button>' : '') + '</div>' : '');
    }

    /* In-flight guard: the 2 s timer and a 12 s request timeout meant up to
     * six concurrent requests were in flight at once on a slow router. */
    let inflight = false;

    function refresh() {
      if (inflight) return Promise.resolve();
      inflight = true;
      return api.dnsQueries().then(function (data) {
        rows = Array.isArray(data) ? data : [];
        renderRows();
      }).catch(function (error) {
        /* A 401 must not become an unhandled rejection from the timer:
         * the API layer already asks for the secret. */
        if (error && error.status === 401) {
          ui.toast('会话已失效，请重新输入密钥', 'error');
          return;
        }
        /* offline: keep the last rows on screen */
      }).then(function () {
        inflight = false;
      }, function () {
        inflight = false;
      });
    }

    table.addEventListener('click', function (event) {
      const btn = event.target && event.target.closest ? event.target.closest('[data-act="more-dns"]') : null;
      if (!btn) return;
      mobileLimit += 100;
      renderRows();
    });

    search.addEventListener('input', ui.debounce(function () {
      keyword = search.value.trim();
      mobileLimit = 60;
      renderRows();
    }, 150));

    ui.$('[data-act="resolve"]', root).addEventListener('click', function () {
      const button = this;
      const input = ui.$('[data-role="resolve-name"]', root);
      const typeSel = ui.$('[data-role="resolve-type"]', root);
      const name = (input.value || '').trim();
      if (!name) { ui.toast('请输入要查询的域名', 'error'); return; }
      button.disabled = true;
      api.dnsResolve(name, typeSel.value)
        .then(function (reply) {
          let answers = [];
          if (reply && Array.isArray(reply.answers)) {
            answers = reply.answers;
          } else if (reply && Array.isArray(reply.answer || reply.Answer)) {
            answers = (reply.answer || reply.Answer).map(function (record) { return record.data; });
          }
          const summary = answers.length
            ? answers.join(', ')
            : (reply && reply.rcode === 3 ? 'NXDOMAIN' : (reply && reply.error ? reply.error : '无记录'));
          ui.toast(name + ' → ' + summary, answers.length ? 'ok' : 'error');
          return refresh();
        })
        .catch(function (error) { ui.toast('查询失败: ' + (error.message || error), 'error'); })
        .then(function () { button.disabled = false; });
    });

    renderTabs();
    renderRows();
    refresh();
    const timer = window.setInterval(function () {
      if (document.hidden) return;
      refresh();
    }, 2000);
    if (ctx.onTeardown) ctx.onTeardown(function () { window.clearInterval(timer); });
    return root;
  }

  window.FlClashViews = window.FlClashViews || {};
  window.FlClashViews.dns = dnsQuery;
})();
