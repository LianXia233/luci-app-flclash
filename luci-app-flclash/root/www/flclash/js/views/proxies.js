/* View: 代理 — group tabs, node grid, single + group latency tests.
 *
 * Manual switching contract (the reason "点击没反应" used to happen):
 *   the clicked node is applied to a *selector* group that actually contains
 *   it — the active group when it is a selector, otherwise the node's primary
 *   selector group. Auto groups (url-test / fallback / load-balance) are
 *   rendered as read-only and explain why instead of failing silently.
 */
(function () {
  'use strict';

  const ui = window.FlClashUI;
  const icon = window.FlClashIcons.svg;

  function selectableOf(group) {
    if (!group) return false;
    if (typeof group.selectable === 'boolean') return group.selectable;
    const type = String(group.type || '').toLowerCase();
    return type === 'selector' || type === 'select';
  }

  function proxies(ctx) {
    const api = ctx.api;
    const state = ctx.state;
    const root = document.createElement('div');
    root.className = 'view page';
    let activeGroup = '';
    let keyword = '';
    let sortByDelay = false;
    let catalog = { activeProfile: '', sources: [] };
    let selectedSource = '';
    let switching = false;
    let testing = false;
    let probeTask = '';
    let probeStartedAt = 0;
    let busy = false;

    root.innerHTML =
      '<div class="page-toolbar">' +
        '<div class="search">' + icon('search', 16) +
          '<input class="input" type="search" placeholder="搜索节点 / 订阅 / 策略组" aria-label="搜索节点">' +
        '</div>' +
        '<select class="select" data-role="source" aria-label="按订阅筛选"></select>' +
        '<button class="btn" data-act="delay" type="button">' + icon('bolt', 16) + '测速</button>' +
        '<button class="btn is-ghost" data-act="sort" type="button">' + icon('swap', 16) + '按延迟</button>' +
      '</div>' +
      '<section class="card" data-role="pp-card" hidden>' +
        '<div class="card-head"><span class="glyph" data-icon="folder"></span><span class="card-title">代理提供者</span>' +
        '<span class="card-end"><span class="chip" data-role="pp-count">0</span></span></div>' +
        '<div data-role="pp-body"></div>' +
      '</section>' +
      '<div class="seg-chips" data-role="groups" role="tablist" aria-label="策略组"></div>' +
      '<div data-role="note"></div>' +
      '<div class="node-grid" data-role="nodes"></div>';

    const search = ui.$('input', root);
    const groupsBar = ui.$('[data-role="groups"]', root);
    const noteBox = ui.$('[data-role="note"]', root);
    const grid = ui.$('[data-role="nodes"]', root);

    function groupList() { return (state.proxies && state.proxies.groups) || []; }
    function globalMode() { return !!(state.status && state.status.mode === 'global') || !!(state.proxies && state.proxies.mode === 'global'); }
    function coreStopped() { return !!(state.proxies && state.proxies.running === false); }

    function groupInfo(name) {
      return groupList().filter(function (group) { return group.name === name; })[0] || null;
    }

    /** Group a click should apply to: active selector, else primary selector.
     * GLOBAL is mihomo's built-in "everything" selector: in rule/direct mode
     * switching it changes nothing, so it is never the default target. It is
     * still usable when the user explicitly opens the GLOBAL tab (mode: global).
     * An active *auto* group never redirects the click to another group — it
     * is blocked with an explanation instead (see `activate`). */
    function targetGroup(node) {
      const groups = (node.groups && node.groups.length) ? node.groups : [node.group];
      if (activeGroup && (activeGroup !== 'GLOBAL' || globalMode()))
        return groups.indexOf(activeGroup) !== -1 ? activeGroup : '';
      const routing = groups.filter(function (name) { return name && name !== 'GLOBAL'; });
      const manual = routing.filter(function (name) { return selectableOf(groupInfo(name)); })[0];
      return manual || routing[0] || groups[0] || node.group || '';
    }

    function renderNote() {
      const group = groupInfo(activeGroup);
      if (coreStopped() && activeGroup) {
        const pending = group && group.now ? '已预选 ' + ui.esc(group.now) + '，' : '';
        noteBox.innerHTML = '<div class="group-note is-quiet">' + icon('info', 16) +
          '<span>内核未启动 · ' + pending + '点击节点会先预存，启动内核后自动生效。</span></div>';
      } else if (activeGroup && group && !selectableOf(group)) {
        noteBox.innerHTML = '<div class="group-note is-quiet">' + icon('info', 16) +
          '<span>「' + ui.esc(group.name) + '」由内核自动挑选节点（' + ui.esc(group.type || 'url-test') +
          '）；仍可点击节点，会自动切换到包含它的手动策略组。</span></div>';
      } else if (activeGroup) {
        const count = (state.proxies && state.proxies.nodes || []).filter(function (node) {
          return (node.groups || [node.group]).indexOf(activeGroup) !== -1;
        }).length;
        noteBox.innerHTML = '<div class="group-note is-quiet">' + icon('layers', 16) +
          '<span>手动策略组 · 共 ' + count + ' 个节点，点击立即切换。</span></div>';
      } else {
        noteBox.innerHTML = '';
      }
      noteBox.hidden = !noteBox.innerHTML;
    }

    function renderGroups() {
      // GLOBAL is a synthetic container and only routes in global mode. In
      // rule/direct mode an apparent selection there succeeds but changes
      // nothing, so keep it out of the tabs entirely.
      if (activeGroup === 'GLOBAL' && !globalMode()) activeGroup = '';
      const groups = groupList().filter(function (group) {
        return group.name !== 'GLOBAL' || globalMode();
      }).sort(function (a, b) {
        return (a.name === 'GLOBAL' ? 1 : 0) - (b.name === 'GLOBAL' ? 1 : 0);
      });
      if (!groups.length) {
        groupsBar.hidden = true;
        groupsBar.innerHTML = '';
        renderNote();
        return;
      }
      groupsBar.hidden = false;
      const all = '<button class="seg-chip' + (activeGroup ? '' : ' is-active') + '" data-group="" type="button">' +
        '<span class="seg-chip-name">全部</span>' +
        '<span class="seg-chip-now">' + groups.length + ' 组</span></button>';
      groupsBar.innerHTML = all + groups.map(function (group) {
        const auto = selectableOf(group) ? '' : '<i class="seg-auto">自动</i>';
        return '<button class="seg-chip' + (activeGroup === group.name ? ' is-active' : '') +
          '" data-group="' + ui.esc(group.name) + '" type="button" role="tab" aria-selected="' + (activeGroup === group.name) + '">' +
          '<span class="seg-chip-name">' + ui.esc(group.name) + '</span>' +
          '<span class="seg-chip-now">' + auto + ui.esc(group.now || (group.count + ' 节点')) + '</span></button>';
      }).join('');
      ui.$$('[data-group]', groupsBar).forEach(function (button) {
        button.addEventListener('click', function () {
          const next = button.getAttribute('data-group');
          if (next === activeGroup) return;
          activeGroup = next;
          renderGroups();
          renderNote();
          renderNodes();
        });
      });
    }

    // Airport subscriptions inject fake "剩余流量/过期时间" entries that are
    // real proxies to dead servers. They must never look clickable.
    const INFO_PREFIXES = ['剩余流量', '过期时间', '套餐', '到期时间', '距离下次', '流量重置', '官网', '订阅', '客服', '建议'];
    function isPlaceholder(name) {
      const text = String(name || '');
      return INFO_PREFIXES.some(function (prefix) { return text.indexOf(prefix) === 0; });
    }

    function sourceLabel(src) {
      return (src && (src.name || src.id)) || '';
    }

    function sourceOfLiveNode(name) {
      if (selectedSource) {
        const chosen = (catalog.sources || []).filter(function (s) { return s.id === selectedSource; })[0];
        if (chosen) return chosen;
      }
      const list = (catalog.sources || []).filter(function (s) {
        return (s.nodes || []).indexOf(name) !== -1;
      });
      return list.filter(function (s) { return s.active; })[0] || list[0] || null;
    }

    function nodesOf() {
      const data = state.proxies || { nodes: [] };
      const chosenSource = selectedSource
        ? (catalog.sources || []).filter(function (s) { return s.id === selectedSource; })[0]
        : null;
      let nodes = (data.nodes || []).filter(function (node) {
        return !isPlaceholder(node.name) && !node.isGroup;
      }).map(function (node) {
        const src = sourceOfLiveNode(node.name);
        return Object.assign({}, node, {
          sourceId: src ? src.id : (catalog.activeProfile || ''),
          sourceName: src ? sourceLabel(src) : ''
        });
      }).filter(function (node) {
        if (chosenSource) {
          const inSource = (chosenSource.nodes || []).indexOf(node.name) !== -1;
          if (!inSource && !node.sourceId) return false;
          if (!inSource && chosenSource.id !== catalog.activeProfile) return false;
        }
        if (activeGroup && (node.group !== activeGroup && (node.groups || []).indexOf(activeGroup) === -1)) return false;
        if (!keyword) return true;
        const haystack = (node.name + ' ' + (node.sourceName || '') + ' ' + (node.type || '') + ' ' + (node.group || '')).toLowerCase();
        return haystack.indexOf(keyword.toLowerCase()) !== -1;
      });

      // Non-active subscription sources also list their nodes so users can
      // distinguish and pick any node directly; clicking one switches to its
      // subscription first and then selects the node by name.
      if (!activeGroup) {
        (catalog.sources || []).forEach(function (src) {
          if (src.id === catalog.activeProfile && (!chosenSource || chosenSource.id === src.id)) return;
          if (chosenSource && chosenSource.id !== src.id) return;
          (src.nodes || []).forEach(function (name) {
            if (isPlaceholder(name)) return;
            if (chosenSource && nodes.some(function (n) { return n.name === name; })) return;
            if (!keyword) {
              nodes.push({
                name: name, type: '', delay: 0, tested: false,
                group: '', groups: [], sourceId: src.id, sourceName: sourceLabel(src), fromCatalogOnly: true
              });
              return;
            }
            const haystack = (name + ' ' + sourceLabel(src)).toLowerCase();
            if (haystack.indexOf(keyword.toLowerCase()) !== -1) {
              nodes.push({
                name: name, type: '', delay: 0, tested: false,
                group: '', groups: [], sourceId: src.id, sourceName: sourceLabel(src), fromCatalogOnly: true
              });
            }
          });
        });
      }

      if (sortByDelay) {
        nodes = nodes.slice().sort(function (a, b) {
          const av = a.delay > 0 ? a.delay : 99999;
          const bv = b.delay > 0 ? b.delay : 99999;
          return av - bv;
        });
      }
      return nodes;
    }

    function delayChip(node) {
      const delay = Number(node.delay) || 0;
      if (node.tested === false) return '<span class="chip chip-plain">未测速</span>';
      if (!delay) {
        // An IPv6-literal node that always times out usually means the router
        // has no IPv6 egress — say so instead of a generic "timeout".
        if (node.serverFamily === 'ipv6') {
          return '<span class="chip is-bad" title="该节点解析为 IPv6 地址，超时可能是本机 IPv6 出口不通（见环境体检）">IPv6 出口?</span>';
        }
        return '<span class="chip is-bad">超时</span>';
      }
      return '<span class="chip is-' + ui.delayTone(delay) + '">' + delay + ' ms</span>';
    }

    // Show the resolved address family so an ipv6-prefer subscription that
    // turned a domain into an IPv6 literal is visible in the node grid.
    function familyChip(node) {
      const family = node.serverFamily;
      if (family !== 'ipv6' && family !== 'ipv4') return '';
      const host = node.serverHost || '';
      const title = family === 'ipv6'
        ? 'IPv6 节点 ' + host + '（若超时请检查本机 IPv6 出口）'
        : 'IPv4 节点 ' + host;
      return '<span class="chip chip-plain" title="' + ui.esc(title) + '">' + family.toUpperCase() + '</span>';
    }

    function nodeCard(node) {
      const active = groupList().some(function (group) {
        // GLOBAL's `now` mirrors a node even in rule mode; ignoring it keeps
        // the "active" badge tied to the group that actually routes traffic.
        if (!activeGroup && group.name === 'GLOBAL') return false;
        return group.now === node.name && (activeGroup ? group.name === activeGroup : selectableOf(group));
      });
      const group = targetGroup(node) || '';
      const activeCard = active && (!node.sourceId || node.sourceId === catalog.activeProfile);
      const groupHint = (!activeGroup && group && group !== (node.sourceName || '')) ? group : '';
      const footText = (node.sourceName || '订阅节点') + (groupHint ? ' · ' + groupHint : '');
      return '<div class="node-card' + (activeCard ? ' is-active' : '') +
        '" data-node="' + ui.esc(node.name) + '" data-group="' + ui.esc(group) + '" data-source="' + ui.esc(node.sourceId || '') + '" role="button" tabindex="0"' +
        ' aria-pressed="' + (activeCard ? 'true' : 'false') + '">' +
        '<div class="node-top"><span class="node-name" title="' + ui.esc(node.name) + '">' + ui.esc(node.name) + '</span>' +
          (activeCard ? '<span class="chip is-ok">当前</span>' : '') + '</div>' +
        '<div class="node-meta">' +
          (node.type ? '<span class="chip chip-plain">' + ui.esc(node.type) + '</span>' : '') +
          familyChip(node) +
          delayChip(node) +
        '</div>' +
        '<div class="node-foot">' +
          '<span class="node-src" title="' + ui.esc(footText) + '">' + ui.esc(footText) + '</span>' +
          (node.fromCatalogOnly ? '' : '<button class="icon-button node-test-btn" data-test="' + ui.esc(node.name) + '" type="button" aria-label="测试 ' + ui.esc(node.name) + ' 延迟" title="测试延迟">' + icon('bolt', 14) + '</button>') +
        '</div></div>';
    }

    function renderNodes() {
      const nodes = nodesOf();
      const running = !state.proxies || state.proxies.running !== false;
      if (!nodes.length) {
        grid.innerHTML = ui.empty(running ? '没有匹配的节点' : '当前配置没有可用节点', 'proxies');
        return;
      }
      grid.innerHTML = nodes.map(nodeCard).join('');

      ui.$$('[data-test]', grid).forEach(function (button) {
        button.addEventListener('click', function (event) {
          event.stopPropagation();
          button.disabled = true;
          const name = button.getAttribute('data-test');
          api.testDelay(name)
            .then(function (result) {
              const value = Number(result && result.value) || 0;
              ui.toast(name + ' · ' + (value ? value + ' ms' : '超时'), value ? 'ok' : 'error');
              updateNodeDelay(name, value, true);
            })
            .catch(function (error) { ui.toast('测速失败: ' + error.message, 'error'); })
            .then(function () { button.disabled = false; });
        });
      });

      ui.$$('.node-card', grid).forEach(function (node) {
        const activate = function () {
          const name = node.getAttribute('data-node');
          const group = node.getAttribute('data-group') || '';
          const srcId = node.getAttribute('data-source') || '';
          const info = group ? groupInfo(group) : null;
          if (!busy) {
            const activeSrc = srcId && catalog.activeProfile && srcId === catalog.activeProfile;
            if (activeSrc && info && info.now === name && selectableOf(info)) {
              ui.toast('当前已在使用 ' + name, 'ok');
              return;
            }
          }
          if (busy || switching) { ui.toast('节点切换中，请稍候'); return; }
          busy = true;
          node.classList.add('is-pending');
          let chain = Promise.resolve();
          // Node belongs to another subscription: switch to that subscription
          // first (global mixin rules targeting absent groups are skipped), then
          // select the node by name without requiring a group.
          if (srcId && catalog.activeProfile && srcId !== catalog.activeProfile) {
            switching = true;
            ui.toast('正在切换到该节点所属订阅…', 'ok');
            chain = api.applyProfile(srcId).then(settleTask);
          }
          chain
            .then(function () {
              return api.selectProxy(group, name, { requestId: 'ui-' + Date.now() });
            })
            .then(function (result) {
              const applied = (result && result.group) || group;
              if (applied) mergeGroupNow(applied, name);
              if (result && result.pending)
                ui.toast('已预选「' + name + '」，内核启动后自动生效', 'ok');
              else
                ui.toast('已切换到 ' + name, 'ok');
              return Promise.all([
                ctx.reloadProxies ? ctx.reloadProxies() : Promise.resolve(),
                loadCatalog()
              ]);
            })
            .catch(function (error) {
              ui.toast('切换失败: ' + (error.message || error), 'error');
            })
            .then(function () {
              busy = false;
              switching = false;
              node.classList.remove('is-pending');
            });
        };
        ui.pressable(node, activate);
        node.addEventListener('keydown', function (event) {
          if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); activate(); }
        });
      });
    }

    function mergeGroupNow(group, name) {
      if (!state.proxies) return;
      const groups = (state.proxies.groups || []).map(function (item) {
        return item.name === group ? Object.assign({}, item, { now: name }) : item;
      });
      state.proxies = Object.assign({}, state.proxies, { groups: groups });
      renderGroups();
      renderNodes();
    }

    function updateNodeDelay(name, value, tested) {
      if (!state.proxies || !state.proxies.nodes) return;
      const nodes = state.proxies.nodes.map(function (node) {
        return node.name === name ? Object.assign({}, node, { delay: value, tested: tested }) : node;
      });
      state.proxies = Object.assign({}, state.proxies, { nodes: nodes });
      renderNodes();
    }

    const sourceSel = ui.$('[data-role="source"]', root);
    function settleTask(reply) {
      if (reply && reply.taskId && ctx.comm) {
        return ctx.comm.waitTask(reply.taskId).then(function (task) {
          if (task && task.state === 'failed') throw new Error(task.error || '任务失败');
          return task || reply;
        });
      }
      return reply;
    }

    function renderSources() {
      const sources = catalog.sources || [];
      if (!sources.some(function (s) { return s.id === selectedSource; })) selectedSource = '';
      sourceSel.innerHTML = '<option value="">全部订阅节点</option>' + sources.map(function (s) {
        const label = (s.name || s.id) + (s.active ? '（使用中）' : '');
        return '<option value="' + ui.esc(s.id) + '"' + (s.id === selectedSource ? ' selected' : '') + '>' + ui.esc(label) + '</option>';
      }).join('');
      sourceSel.value = selectedSource;
    }

    function loadCatalog() {
      return api.nodeCatalog().then(function (data) {
        if (data && Array.isArray(data.sources)) {
          catalog = data;
          renderSources();
          renderNodes();
        }
      }).catch(function () { sourceSel.hidden = true; });
    }

    sourceSel.addEventListener('change', function () {
      selectedSource = sourceSel.value || '';
      if (selectedSource && selectedSource !== catalog.activeProfile) activeGroup = '';
      renderGroups();
      renderNote();
      renderNodes();
    });

    search.addEventListener('input', ui.debounce(function () {
      keyword = search.value.trim();
      renderNodes();
    }, 150));

    function probeButton(text) {
      const button = ui.$('[data-act="delay"]', root);
      if (!button) return;
      button.innerHTML = icon('bolt', 16) + text;
    }

    function finishProbe(task, failed) {
      testing = false;
      probeTask = '';
      probeStartedAt = 0;
      probeButton('测速');
      if (failed) {
        ui.toast('测速任务失败: ' + (task && task.error || '未知错误'), 'error');
        return;
      }
      const stats = (task && task.result && task.result.stats) || {};
      const total = Number(stats.total) || 0;
      const success = Number(stats.success) || 0;
      let message = '测速完成: ' + success + '/' + total + ' 节点可用';
      if (stats.p50Ms) message += ' · P50 ' + Math.round(stats.p50Ms) + ' ms';
      if (stats.p95Ms) message += ' · P95 ' + Math.round(stats.p95Ms) + ' ms';
      if (stats.cancelled) message += ' · 已取消 ' + stats.cancelled;
      ui.toast(message, 'ok');
      if (ctx.reloadProxies) ctx.reloadProxies().catch(function () {});
    }

    if (ctx.watch) {
      const offTasks = ctx.watch('tasks', function (payload) {
        // comm.watch('tasks') delivers the whole task list, not one task.
        const list = Array.isArray(payload) ? payload : (payload ? [payload] : []);
        list.forEach(function (task) {
          if (!task || task.kind !== 'probe.batch') return;
          // A running event can arrive before the POST response names the task.
          // The engine allows only one batch at a time, so the first running
          // probe.batch event belongs to this click; do not compare clocks.
          if (!probeTask && testing && task.state === 'running') {
            probeTask = task.id || '';
          }
          if (!probeTask || task.id !== probeTask) return;
          if (task.state === 'running') {
            testing = true;
            const progress = Number(task.progress) || 0;
            probeButton('测速中 ' + Math.round(progress) + '%');
          } else if (task.state === 'done') {
            finishProbe(task, false);
          } else if (task.state === 'failed') {
            finishProbe(task, true);
          }
        });
      });
      if (ctx.onTeardown && typeof offTasks === 'function') ctx.onTeardown(offTasks);
    }

    ui.$('[data-act="delay"]', root).addEventListener('click', function () {
      const button = this;
      if (testing) {
        // Second click cancels the current task; it never queues another
        // batch behind the one already running.
        api.probeCancel(probeTask || undefined)
          .then(function () { ui.toast('已请求取消测速', 'ok'); })
          .catch(function (error) { ui.toast('取消失败: ' + error.message, 'error'); });
        return;
      }
      const groups = groupList();
      const target = activeGroup || (groups[0] && groups[0].name);
      if (!target) { ui.toast('没有可测速的策略组', 'error'); return; }
      probeStartedAt = Date.now();
      testing = true;
      button.disabled = false;
      button.innerHTML = icon('refresh', 16) + '测速中…';
      api.probeBatch({ group: target, mode: 'native', concurrency: 8, timeoutMs: 5000 })
        .then(function (reply) {
          probeTask = (reply && reply.taskId) || probeTask;
          if (reply && reply.total) probeButton('测速中 0/' + reply.total);
        })
        .catch(function (error) {
          testing = false;
          probeTask = '';
          button.innerHTML = icon('bolt', 16) + '测速';
          ui.toast('测速失败: ' + error.message, 'error');
        });
    });

    ui.$('[data-act="sort"]', root).addEventListener('click', function () {
      sortByDelay = !sortByDelay;
      this.classList.toggle('is-primary', sortByDelay);
      renderNodes();
    });

    renderGroups();
    renderNote();
    renderNodes();

    const off = ctx.watch('proxies', function () {
      renderGroups();
      renderNote();
      renderNodes();
    });
    if (ctx.onTeardown) ctx.onTeardown(off);

    ctx.onProxies = function () { renderGroups(); renderNote(); renderNodes(); };
    loadCatalog();
    if (ctx.watch) {
      const offProfiles = ctx.watch('profiles', function () {
        loadCatalog();
      });
      if (ctx.onTeardown && typeof offProfiles === 'function') ctx.onTeardown(offProfiles);
    }
    // Proxy providers (mihomo /providers/proxies). Hidden when the core has
    // none or does not support the API — never a fake list.
    const ppCard = ui.$('[data-role="pp-card"]', root);
    const ppBody = ui.$('[data-role="pp-body"]', root);
    const ppCount = ui.$('[data-role="pp-count"]', root);
    function loadProxyProviders() {
      api.proxyProviders().then(function (data) {
        const map = (data && data.providers) || {};
        /* mihomo exposes every plain proxy/group as a synthetic "Compatible"
         * provider, so the raw list repeats the groups from the selector row
         * below and shows a bogus 0001-01-01 date. Only real providers
         * (http/file) belong here; with none, the card stays hidden. */
        const names = Object.keys(map).filter(function (name) {
          const item = map[name] || {};
          return item.vehicleType && item.vehicleType !== 'Compatible';
        });
        if (!names.length) { ppCard.hidden = true; return; }
        ppCard.hidden = false;
        ppCount.textContent = String(names.length);
        ppBody.innerHTML = names.map(function (name) {
          const item = map[name] || {};
          const remote = item.vehicleType === 'HTTP';
          return '<div class="settings-row"><div class="row-copy">' +
            '<div class="row-title is-file">' + ui.esc(name) + '</div>' +
            '<div class="row-desc">' + (item.count != null ? ui.esc(item.count) + ' 个节点' : ui.esc(item.type || '-')) +
            (item.updatedAt ? ' · ' + ui.esc(String(item.updatedAt).slice(0, 10)) : '') + '</div></div>' +
            (remote
              ? '<button class="btn" data-ppupdate="' + ui.esc(name) + '" type="button">' + icon('refresh', 15) + '更新</button>'
              : '<span class="chip chip-plain">本地</span>') +
            '</div>';
        }).join('');
        ui.$$('[data-ppupdate]', ppBody).forEach(function (button) {
          button.addEventListener('click', function () {
            button.disabled = true;
            api.updateProxyProvider(button.getAttribute('data-ppupdate'))
              .then(function () { ui.toast('代理提供者已更新', 'ok'); loadProxyProviders(); ctx.refresh && ctx.refresh('proxies'); })
              .catch(function (error) { ui.toast('更新失败: ' + error.message, 'error'); })
              .then(function () { button.disabled = false; });
          });
        });
      }).catch(function () { ppCard.hidden = true; });
    }
    loadProxyProviders();

    return root;
  }

  window.FlClashViews = window.FlClashViews || {};
  window.FlClashViews.proxies = proxies;
})();
