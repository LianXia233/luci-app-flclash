/*
 * FlClash — Proxy Groups / Nodes.
 *
 * Reads the live proxy set from flclash-api through rpcd and switches/testing
 * via the same object. Selection is optimistic-free: every action re-reads the
 * authoritative group state, so a URL-test group that re-picks a member is
 * shown correctly instead of a stale local guess.
 */
'use strict';
'require view';
'require ui';
'require dom';
'require poll';
'require flclash.compat';
'require flclash as fc';

function selectable(group) {
	if (!group)
		return false;
	if (group.selectable === false)
		return false;
	if (group.selectable === true)
		return true;
	return [ 'selector', 'select' ].includes(String(group.type || '').toLowerCase());
}

function delayChip(node) {
	if (!node.tested)
		return E('span', { 'class': 'label' }, _('untested'));
	const value = Number(node.delay);
	if (!(value > 0))
		return E('span', { 'class': 'label warning' }, _('timeout'));
	const cls = value < 200 ? 'success' : (value < 500 ? 'warning' : '');
	return E('span', { 'class': 'label ' + cls }, _('%d ms').format(value));
}

/* 只解析订阅 YAML 里 proxies: 段的 name/type，用来在不动当前运行配置的前提下
 * 预览其它订阅有哪些节点。订阅基本都是块式写法，另兼容 `- {name: x, type: y}`。 */
function parseYamlProxies(text) {
	const out = [];
	let inProxies = false;
	let cur = null;
	const push = () => { if (cur) out.push(cur); cur = null; };
	for (const raw of String(text || '').split('\n')) {
		const line = raw.replace(/\r$/, '');
		if (/^proxies:\s*$/.test(line)) { inProxies = true; continue; }
		if (!inProxies)
			continue;
		if (/^[A-Za-z0-9_-]+:\s*$/.test(line)) { inProxies = false; push(); continue; }
		const inline = line.match(/^\s*-\s*\{(.*)\}\s*$/);
		if (inline) {
			push();
			const name = inline[1].match(/name:\s*['"]?([^,'"]+)/);
			const type = inline[1].match(/type:\s*['"]?([A-Za-z0-9_-]+)/);
			cur = { name: name ? name[1].trim() : '', type: type ? type[1] : '' };
			continue;
		}
		const name = line.match(/^\s*-\s*name:\s*(.*)$/);
		if (name) { push(); cur = { name: name[1].trim().replace(/^["']|["']$/g, ''), type: '' }; continue; }
		const type = line.match(/^\s*type:\s*(.*)$/);
		if (type && cur && !cur.type) cur.type = type[1].trim().replace(/^["']|["']$/g, '');
	}
	push();
	return out.filter((n) => n.name);
}

return view.extend({
	load: function () {
		return Promise.all([
			L.resolveDefault(fc.proxies(), { groups: [], nodes: [], running: false }),
			L.resolveDefault(fc.profiles(), { profiles: [] })
		]);
	},

	render: function (data) {
		const live = (data && data[0]) || {};
		const profs = (data && data[1]) || {};
		const state = {
			groups: live.groups || [],
			nodes: live.nodes || [],
			running: !!live.running,
			profiles: profs.profiles || [],
			view: null,
			profileNodes: null,
			active: null,
			keyword: '',
			sortByDelay: false,
			busy: false
		};

		const controller = this;
		/* Poll failures stay in a floating bubble: this page refreshes every
		 * 5 s, and a toast per poll (or an inline block that reflows the
		 * table) is far worse than one small dismissable overlay. */
		let apiDismissed = false;
		const apiNotice = E('div', {
			'class': 'flclash-api-bubble',
			'role': 'status',
			'style': 'display:none'
		});
		function hideApiNotice() {
			apiNotice.style.display = 'none';
		}
		function paintApiNotice(res) {
			if (!res || !res.error) {
				apiDismissed = false;
				hideApiNotice();
				return;
			}
			if (apiDismissed) {
				hideApiNotice();
				return;
			}
			const down = res.api_down || /is not running/i.test(res.error || '');
			dom.content(apiNotice, [
				E('div', { 'class': 'flclash-api-bubble-body' }, [
					E('strong', {}, _('Cannot reach flclash-api.')),
					E('div', {}, down
						? _('The control service is stopped. It is started automatically; if this persists, open the Status page and press "Restart service".')
						: _('The backend is busy or restarting. The list refreshes automatically.')),
					E('div', { 'class': 'flclash-api-bubble-actions' }, [
						E('button', {
							'class': 'btn cbi-button',
							'click': ui.createHandlerFn(controller, () => {
								apiDismissed = false;
								return refresh(true);
							})
						}, [ _('Retry') ])
					])
				]),
				E('button', {
					'class': 'flclash-api-bubble-close',
					'title': _('Close'),
					'aria-label': _('Close'),
					'click': (ev) => {
						ev.preventDefault();
						apiDismissed = true;
						hideApiNotice();
					}
				}, [ '×' ])
			]);
			apiNotice.style.display = '';
		}
		const groupBar = E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px' });
		const nodeBody = E('tbody');
		const summary = E('small');
		const profileSelect = E('select', { 'class': 'cbi-input-select' });

		const table = E('table', { 'class': 'table flclash-table flclash-node-table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th flclash-col-node' }, _('Node')),
				E('th', { 'class': 'th flclash-col-type' }, _('Type')),
				E('th', { 'class': 'th flclash-col-delay' }, _('Delay')),
				E('th', { 'class': 'th flclash-col-groups' }, _('Groups')),
				E('th', { 'class': 'th flclash-actions' }, _('Actions'))
			]),
			nodeBody
		]);

		function groupByName(name) {
			return state.groups.find((g) => g.name === name) || null;
		}

		function targetGroup(node) {
			const active = state.active ? groupByName(state.active) : null;
			if (active && selectable(active) && (node.groups || []).includes(active.name))
				return active;
			const candidates = state.groups.filter((g) =>
				g.name !== 'GLOBAL' && selectable(g) && (node.groups || []).includes(g.name));
			if (candidates.length)
				return candidates[0];
			return state.groups.find((g) =>
				g.name !== 'GLOBAL' && (node.groups || []).includes(g.name)) || null;
		}

		function visibleNodes() {
			let nodes = state.nodes.filter((n) => !n.isGroup);
			if (state.active) {
				const group = groupByName(state.active);
				if (group)
					nodes = nodes.filter((n) => (n.groups || []).includes(group.name) ||
						group.nodes && group.nodes.includes(n.name));
			}
			if (state.keyword) {
				const kw = state.keyword.toLowerCase();
				nodes = nodes.filter((n) =>
					String(n.name || '').toLowerCase().includes(kw) ||
					String(n.type || '').toLowerCase().includes(kw) ||
					(n.groups || []).join(' ').toLowerCase().includes(kw));
			}
			if (state.sortByDelay)
				nodes = nodes.slice().sort((a, b) => {
					const da = a.tested && a.delay > 0 ? a.delay : 999999;
					const db = b.tested && b.delay > 0 ? b.delay : 999999;
					return da - db;
				});
			return nodes;
		}

		function paintGroups() {
			const chips = [];
			chips.push(E('button', {
				'class': 'btn cbi-button ' + (state.active == null ? 'cbi-button-action' : ''),
				'click': ui.createHandlerFn(controller, () => {
					state.active = null;
					paint();
				})
			}, [ _('All') ]));
			for (const group of state.groups) {
				const now = group.now ? ' → ' + group.now : '';
				chips.push(E('button', {
					'class': 'btn cbi-button ' + (state.active === group.name ? 'cbi-button-action' : ''),
					'click': ui.createHandlerFn(controller, () => {
						state.active = group.name;
						paint();
					})
				}, [ group.name + now ]));
			}
			dom.content(groupBar, chips);
		}

		function paintNodes() {
			if (state.view) {
				paintProfileNodes();
				return;
			}
			const nodes = visibleNodes();
			dom.content(summary, _('Showing %d of %d nodes').format(nodes.length, state.nodes.length));
			if (!state.running) {
				dom.content(nodeBody, E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td', 'colspan': 5 }, _('The proxy core is not running. Start it on the status page.'))
				]));
				return;
			}
			dom.content(nodeBody, nodes.map((node) => {
				const group = targetGroup(node);
				const canSwitch = group && selectable(group) && group.now !== node.name;
				return E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td' }, [
						E('strong', {}, node.name),
						group && group.now === node.name ? E('span', { 'class': 'label success', 'style': 'margin-left:6px' }, _('Active')) : ''
					]),
					E('td', { 'class': 'td' }, node.type || '—'),
					E('td', { 'class': 'td' }, delayChip(node)),
					E('td', { 'class': 'td' }, (node.groups && node.groups.length)
						? node.groups.map((name) => E('span', {
							'class': 'label' + (group && group.name === name ? ' success' : ''),
							'style': 'margin:1px 2px'
						}, name))
						: '—'),
					E('td', { 'class': 'td flclash-actions' }, [
						E('div', { 'class': 'flclash-actions-inner' }, [
							canSwitch ? E('button', {
								'class': 'btn cbi-button cbi-button-positive',
								'click': ui.createHandlerFn(controller, () => runAction(
									() => fc.run(fc.selectProxy, { group: group.name, name: node.name })))
							}, [ _('Use node') ]) : '',
							E('button', {
								'class': 'btn cbi-button',
								'click': ui.createHandlerFn(controller, () => runAction(
									() => fc.run(fc.testProxy, { name: node.name, group: group ? group.name : undefined })))
							}, [ _('Test') ])
						])
					])
				]);
			}));
		}

		function paintProfiles() {
			const options = [ E('option', { 'value': '', 'selected': state.view ? null : 'selected' },
				_('Running config (live)')) ];
			for (const profile of state.profiles) {
				options.push(E('option', {
					'value': profile.id,
					'selected': state.view === profile.id ? 'selected' : null
				}, (profile.name || profile.id) + (profile.active ? '  (' + _('In use') + ')' : '')));
			}
			dom.content(profileSelect, options);
		}

		/* 查看非当前配置的节点：只读展示，另外提供“切到这个配置”。 */
		function paintProfileNodes() {
			const nodes = state.profileNodes || [];
			dom.content(summary, nodes.length
				? _('%d nodes in this profile').format(nodes.length)
				: _('Loading…'));
			if (!nodes.length) {
				dom.content(nodeBody, E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td', 'colspan': 5 }, _('No nodes parsed from this profile.'))
				]));
				return;
			}
			dom.content(nodeBody, nodes.map((node) => E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, E('strong', {}, node.name)),
				E('td', { 'class': 'td' }, node.type || '—'),
				E('td', { 'class': 'td' }, '—'),
				E('td', { 'class': 'td' }, '—'),
				E('td', { 'class': 'td flclash-actions' }, [
					E('div', { 'class': 'flclash-actions-inner' }, [
						E('button', {
							'class': 'btn cbi-button cbi-button-positive',
							'click': ui.createHandlerFn(controller, () => runAction(
								() => fc.run(fc.applyProfile, { id: state.view }, 180000)))
						}, [ _('Use this profile') ])
					])
				])
			])));
		}

		function switchView(id) {
			state.view = id || null;
			state.profileNodes = null;
			if (state.view) {
				const profile = state.profiles.find((p) => p.id === state.view);
				if (profile && profile.active) {
					state.view = null;
					paint();
					return;
				}
			}
			paint();
			if (!state.view)
				return;
			fc.run(fc.profileRaw, { id: state.view }, 30000).then((res) => {
				state.profileNodes = parseYamlProxies(res && res.text);
				paint();
			}).catch((error) => {
				fc.notifyError(error);
				paint();
			});
		}

		function paint() {
			paintGroups();
			paintProfiles();
			paintNodes();
		}

		function refresh(toast) {
			if (state.view)
				return Promise.resolve();
			return Promise.resolve(fc.proxies()).then((res) => {
				if (res && res.error) {
					paintApiNotice(res);
					if (toast)
						fc.notifyError(res.error);
					return;
				}
				paintApiNotice(null);
				state.groups = (res && res.groups) || [];
				state.nodes = (res && res.nodes) || [];
				state.running = !!(res && res.running);
				paint();
			}).catch((error) => {
				paintApiNotice({ error: (error && error.message) || String(error) });
				if (toast)
					fc.notifyError(error);
			});
		}

		function runAction(fn) {
			if (state.busy)
				return Promise.resolve();
			state.busy = true;
			return Promise.resolve(fn()).then(() => refresh()).catch((error) => {
				fc.notifyError(error);
			}).finally(() => {
				state.busy = false;
			});
		}

		const search = E('input', {
			'class': 'cbi-input-text',
			'placeholder': _('Filter nodes'),
			'style': 'min-width:14rem',
			'input': ui.createHandlerFn(this, (ev) => {
				state.keyword = ev.target.value.trim();
				paintNodes();
			})
		});

		profileSelect.addEventListener('change', ui.createHandlerFn(this, (ev) => switchView(ev.target.value)));
		const toolbar = E('div', { 'class': 'flclash-toolbar' }, [
			profileSelect,
			search,
			E('div', { 'class': 'flclash-actions-inner' }, [
			E('button', {
				'class': 'btn cbi-button',
				'click': ui.createHandlerFn(this, () => {
					state.sortByDelay = !state.sortByDelay;
					paintNodes();
				})
			}, [ _('Sort by delay') ]),
			E('button', {
				'class': 'btn cbi-button cbi-button-action',
				'click': ui.createHandlerFn(this, () => {
					const group = state.active ? groupByName(state.active)
						: (state.groups.find((g) => g.name !== 'GLOBAL') || state.groups[0]);
					if (!group) {
						fc.notifyError(_('No proxy group available.'));
						return;
					}
					return runAction(() => fc.run(fc.testGroup, { group: group.name }, 60000));
				})
			}, [ _('Test group') ]),
			E('button', { 'class': 'btn cbi-button', 'click': ui.createHandlerFn(this, () => refresh(true)) }, [ _('Refresh') ])
			]),
			E('span', { 'class': 'flclash-fill' }),
			summary
		]);

		paint();
		poll.add(refresh, 5);

		return E('div', { 'class': 'cbi-map' }, [
			E('link', { 'rel': 'stylesheet', 'href': L.env.flclashCssUrl || L.resource('flclash.css') }),
			E('h2', {}, _('FlClash — Proxy Groups')),
			E('div', { 'class': 'cbi-section-descr' },
				_('Switching a node applies to the selector group that actually contains it; URL-test groups are re-picked by the core.')),
			apiNotice,
			toolbar,
			groupBar,
			E('div', { 'class': 'cbi-section' }, [ table ])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
