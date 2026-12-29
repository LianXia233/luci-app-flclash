/*
 * FlClash — Advanced Settings.
 *
 * One form.Map with tabs. The Runtime tab stores UCI keys consumed by the
 * init script; DNS / Mixin / Rules / Backups are API-backed panels rendered
 * through DummyValue options with their own immediate actions.
 */
'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require dom';
'require poll';
'require flclash.compat';
'require flclash as fc';

/* Tag option rows with classes only — never wrap or move `label + field`,
 * because Vantage attaches its `.vt-help` buttons via the adjacent sibling
 * selector `.cbi-value > .cbi-value-title + .cbi-value-field`. */
function markFormRows(root) {
	if (!root)
		return;
	for (const cv of root.querySelectorAll('.cbi-value')) {
		if (!cv.querySelector(':scope > .cbi-value-title'))
			continue;
		cv.classList.add('flc-row');
		const isFlag = cv.getAttribute('data-widget') === 'CBI.FlagValue' ||
			!!cv.querySelector(':scope > .cbi-value-field > .cbi-checkbox');
		if (isFlag)
			cv.classList.add('flc-switch-row');
	}
}

function insertGroupHeading(targetEl, text, key) {
	if (!targetEl || !targetEl.parentNode)
		return;
	const tag = key || targetEl.id || text;
	let head = targetEl.parentNode.querySelector(
		':scope > .flc-group-head[data-flc-head-for="' + tag + '"]');
	if (!head) {
		head = E('div', { 'class': 'flc-group-head', 'data-flc-head-for': tag }, [
			E('span', { 'class': 'flc-group-bar' }),
			E('span', { 'class': 'flc-group-title' }, text)
		]);
	} else {
		const titleEl = head.querySelector('.flc-group-title');
		if (titleEl && titleEl.textContent !== text)
			dom.content(titleEl, text);
	}
	if (targetEl.previousElementSibling !== head)
		targetEl.parentNode.insertBefore(head, targetEl);
}

/* ------------------------------------------------------- DNS engine panel */

function renderDnsEnginePanel() {
	const self = this;
	const container = E('div', { 'class': 'fla-dns-panel' });
	const status = E('div', { 'class': 'fla-dns-status' });
	const sourceBox = E('div', {});
	const queryBox = E('div', {});
	const search = E('input', {
		'class': 'cbi-input-text fla-dns-search', 'type': 'search',
		'placeholder': _('Filter domain / client / upstream')
	});
	const name = E('input', { 'class': 'cbi-input-text fla-resolve-name', 'placeholder': 'example.com' });
	const type = E('select', { 'class': 'cbi-input-select fla-resolve-type', 'aria-label': _('Type') });
	for (const item of [ 'A', 'AAAA', 'CNAME', 'TXT', 'MX', 'NS', 'SRV', 'HTTPS' ])
		type.appendChild(E('option', { 'value': item }, item));

	const chip = (value, color) => E('span', {
		'class': 'cbi-button cbi-button-' + (color || 'neutral'),
		'style': 'padding:1px 6px;font-size:90%'
	}, value);

	const table = (headers, rows, extraClass) => {
		if (!rows.length)
			return E('div', { 'class': 'flclash-empty fla-empty-box' }, _('No data yet.'));
		return E('div', { 'class': 'flclash-table-wrap fla-scroll-table ' + (extraClass || '') }, [
			E('table', { 'class': 'table flclash-table fla-data-table' }, [
				E('tr', { 'class': 'tr table-titles' }, headers.map((h) => E('th', { 'class': 'th' }, h))),
				...rows.map((cells) => E('tr', { 'class': 'tr' },
					cells.map((cell) => E('td', { 'class': 'td' }, cell))))
			])
		]);
	};

	const kvItem = (label, value, extraClass) => E('div', { 'class': extraClass || '' }, [
		E('span', { 'class': 'flclash-k' }, label),
		E('span', { 'class': 'flclash-v' }, value)
	]);

	const notice = (text, kind) => {
		const lines = String(text || '').split(/;\s+/).map((line) => line.trim()).filter(Boolean);
		if (!lines.length)
			return '';
		const tone = kind === 'error' ? 'error' : 'warning';
		return E('div', { 'class': 'flclash-notice ' + tone }, [
			E('div', { 'class': 'flclash-notice-title' }, tone === 'error' ? _('Error') : _('Notice')),
			...lines.map((line) => E('div', { 'class': 'flclash-notice-line' }, line))
		]);
	};

	const endpointBlock = (urls, title, detail, tone) => E('div', { 'class': 'flclash-psn' }, [
		E('div', { 'class': 'flclash-psn-head' }, [
			E('span', { 'class': 'flclash-psn-title' }, title),
			E('span', { 'class': 'label ' + (tone || '') }, detail)
		]),
		E('div', { 'class': 'flclash-psn-list' },
			urls.map((url) => E('code', { 'class': 'flclash-psn-url' }, url)))
	]);

	const resolveOut = E('div', { 'class': 'fla-resolve-out', 'aria-live': 'polite' });

	const fmtTime = (unix) => {
		try { return new Date((unix || 0) * 1000).toLocaleTimeString(); }
		catch (error) { return '—'; }
	};

	const run = (call, params, message) => fc.run(call, params || {}).then(() => {
		fc.notifyOk(message);
		return refresh();
	}).catch(fc.notifyError);

	let statusSig = null, sourceSig = null, querySig = null;
	const refresh = () => {
		const filter = String(search.value || '').trim();
		return Promise.all([
			fc.dnsEngine(),
			fc.dnsEngineQueries({ limit: 120, q: filter })
		]).then(([ data, queries ]) => {
			data = data || {};
			const cfg = data.settings || {};
			const cache = data.cache || {};
			const audit = data.audit || {};
			const ruleCounts = data.rules || {};
			const hitRate = Math.round((cache.hit_rate || 0) * 1000) / 10;

			const ap = cfg.airport_proxy_dns || [];
			const def = cfg.proxy_dns || [];
			const sig = JSON.stringify([ data.running, data.listen, data.core, cfg.mode, cfg.foreign_via,
				cache.entries, cache.capacity, hitRate, data.learned, audit.total, audit.domestic,
				audit.foreign, audit.blocked, audit.failed, ruleCounts, ap, def,
				data.last_error, data.rule_update && data.rule_update.error ]);
			if (sig !== statusSig) {
				statusSig = sig;
				const psnBlock = ap.length
					? endpointBlock(ap, _('Airport proxy-server-nameserver'),
						_('Direct-isolated, resolves current profile nodes only (%d)').format(ap.length), 'success')
					: (def.length
						? endpointBlock(def, _('Default proxy-server-nameserver'),
							_('Airport DNS not set, using defaults (%d)').format(def.length), '')
						: E('div', { 'class': 'flclash-psn is-empty' }, [
							E('span', { 'class': 'flclash-k' }, 'proxy-server-nameserver'),
							E('span', { 'class': 'flclash-psn-empty' }, _('Not set (using domestic DNS directly)'))
						]));

				dom.content(status, [
					E('div', { 'class': 'flclash-kv flclash-dns-stats' }, [
						kvItem(_('Status'), data.running ? chip(_('Running'), 'positive') : chip(_('Stopped'), 'negative')),
						kvItem(_('Listen'), E('code', {}, data.listen || '—')),
						kvItem(_('Core'), E('code', {}, data.core || '—')),
						kvItem(_('Split mode'), '%s · %s'.format(cfg.mode || '—', cfg.foreign_via || '—')),
						kvItem(_('Cache'), '%d / %d (%s%%)'.format(cache.entries || 0, cache.capacity || 0, hitRate)),
						kvItem(_('Learned'), String(data.learned || 0)),
						kvItem(_('Queries'), '%d (%s %d · %s %d · %s %d · %s %d)'.format(
							audit.total || 0, _('Direct'), audit.domestic || 0,
							_('Proxy'), audit.foreign || 0, _('Blocked'), audit.blocked || 0,
							_('Failed'), audit.failed || 0), 'flclash-kv-wide'),
						kvItem(_('Rules'), '%s %d · %s %d · %s %d · %s %d · CN %d'.format(
							_('Direct'), ruleCounts.domestic || 0,
							_('Proxy'), ruleCounts.foreign || 0,
							_('Blocked'), ruleCounts.block || 0,
							_('Adblock'), ruleCounts.adblock || 0,
							ruleCounts.cn_ips || 0), 'flclash-kv-full')
					]),
					psnBlock,
					notice(data.last_error, 'warning'),
					notice(data.rule_update && data.rule_update.error, 'warning')
				]);
			}

			const upstreams = [].concat(data.domestic || [], data.foreign || []);
			const srcSig = JSON.stringify([upstreams, data.sources || []]);
			if (srcSig !== sourceSig) {
				sourceSig = srcSig;
				dom.content(sourceBox, [
					E('div', { 'class': 'fla-subhead' }, E('h3', {}, _('Upstreams'))),
					table(
						[ _('Tag'), _('Address'), _('Avg'), _('Success'), _('Fail'), _('Last error') ],
						upstreams.map((up) => [
							up.tag || '—',
							E('code', {}, up.addr || '—'),
							(up.avg_ms || 0) + ' ms',
							String(up.success || 0),
							String(up.failure || 0),
							up.last_error || '—'
						]),
						'fla-upstream-table'
					),
					E('div', { 'class': 'fla-subhead' }, E('h3', {}, _('Rule sources'))),
					table(
						[ _('Category'), _('URL'), _('Rules'), _('Updated'), _('Error') ],
						(data.sources || []).map((source) => [
							source.category || '—',
							E('code', {}, source.url || '—'),
							String(source.rules || 0),
							source.updated ? fmtTime(source.updated) : '—',
							source.error || '—'
						]),
						'fla-source-table'
					)
				]);
			}

			const list = (queries && queries.queries) || [];
			const qSig = JSON.stringify(list);
			if (qSig !== querySig) {
				querySig = qSig;
				dom.content(queryBox, [
					E('div', { 'class': 'fla-subhead' }, E('h3', {}, _('Recent queries'))),
					table(
						[ _('Time'), _('Client'), _('Domain'), _('Type'), _('Path'), _('Rule'), _('Upstream'), _('ms'), _('Answer') ],
						list.map((row) => [
							fmtTime(row.ts),
							row.client || '—',
							row.domain || '—',
							row.qtype || '—',
							row.group || '—',
							row.rule || '—',
							row.upstream ? E('code', {}, row.upstream) : '—',
							String(row.latency_ms || 0),
							(row.answers || []).join(', ') || (row.rcode === 3 ? 'NXDOMAIN' : (row.rcode === 2 ? 'SERVFAIL' : '—'))
						]),
						'fla-query-table fla-bounded-table'
					)
				]);
			}
		}).catch((error) => {
			dom.content(status, notice(error && error.message ? error.message : String(error), 'error'));
		});
	};

	const resolveBtn = E('button', {
		'type': 'button', 'class': 'btn cbi-button cbi-button-action fla-resolve-btn',
		'click': ui.createHandlerFn(self, () => {
			const host = String(name.value || '').trim();
			if (!host)
				return;
			dom.content(resolveOut, _('Resolving…'));
			fc.run(fc.resolveDnsEngine, { name: host, type: type.value }).then((result) => {
				const answer = (result && result.answers && result.answers.length)
					? result.answers.join(', ')
					: ((result && result.rcode === 3) ? 'NXDOMAIN' : _('No answer'));
				const summary = '%s %s → %s · %s · %s · %d ms'.format(
					host, type.value, answer,
					(result && result.group) || '—',
					(result && result.upstream) || '—',
					(result && result.elapsed_ms) || 0);
				dom.content(resolveOut, summary);
			}).catch((err) => {
				dom.content(resolveOut, '');
				fc.notifyError(err);
			});
		})
	}, _('Resolve'));

	dom.content(container, [
		E('div', { 'class': 'flc-group-head fla-panel-top-head' }, [
			E('span', { 'class': 'flc-group-bar' }),
			E('span', { 'class': 'flc-group-title' }, _('DNS engine status'))
		]),
		E('div', { 'class': 'fla-panel-descr' },
			_('The native Rust/Tokio engine answers every DNS query of this plugin: split, cache, rules, ad blocking, ECS and failover. Changes apply within ~2 seconds; no service restart is needed.')),
		status,
		E('div', { 'class': 'fla-dns-toolbar' }, [
			search,
			E('div', { 'class': 'fla-btn-group' }, [
				E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.createHandlerFn(self, refresh) }, _('Refresh')),
				E('button', {
					'type': 'button', 'class': 'btn cbi-button cbi-button-negative',
					'click': ui.createHandlerFn(self, () => run(fc.flushDnsEngine, {}, _('Cache cleared.')))
				}, _('Clear cache')),
				E('button', {
					'type': 'button', 'class': 'btn cbi-button',
					'click': ui.createHandlerFn(self, () => run(fc.reloadDnsEngine, {}, _('Engine reloaded.')))
				}, _('Reload')),
				E('button', {
					'type': 'button', 'class': 'btn cbi-button cbi-button-action',
					'click': ui.createHandlerFn(self, () => run(fc.updateDnsEngineRules, {}, _('Rule update started.')))
				}, _('Update rules'))
			])
		]),
		E('div', { 'class': 'fla-resolve-bar' }, [
			E('span', { 'class': 'fla-resolve-label' }, _('Resolve now')),
			name,
			type,
			resolveBtn
		]),
		resolveOut,
		sourceBox,
		queryBox
	]);

	let timer = null, disposed = false;
	const tick = () => {
		if (disposed)
			return;
		/* Poll only while the DNS tab is actually visible on screen. */
		const ready = container.getClientRects().length > 0 && !document.hidden
			? refresh() : Promise.resolve();
		ready.finally(() => {
			if (!disposed)
				timer = window.setTimeout(tick, 5000);
		});
	};
	timer = window.setTimeout(tick, 1500);
	refresh();
	container._refreshDns = refresh;
	container._dispose = () => {
		disposed = true;
		if (timer)
			window.clearTimeout(timer);
		timer = null;
	};

	return container;
}

/* ----------------------------------------------------------- Mixin panel */

function renderMixinPanel() {
	const area = E('textarea', {
		'class': 'cbi-input-textarea flclash-mono fla-code-area',
		'rows': 16,
		'placeholder': '# Example:\ndns:\n  enhanced-mode: fake-ip\nrules:\n  - DOMAIN-SUFFIX,example.com,DIRECT'
	});
	const badge = E('span', { 'class': 'label success fla-mixin-badge' });
	const result = E('div', { 'class': 'fla-validate-result' });
	const state = { saved: '' };

	function paintBadge() {
		const dirty = area.value !== state.saved;
		dom.content(badge, dirty ? _('Unsaved changes') : _('Saved'));
		badge.className = 'label fla-mixin-badge ' + (dirty ? 'warning' : 'success');
	}

	area.addEventListener('input', paintBadge);

	L.resolveDefault(fc.mixin(), {}).then((res) => {
		state.saved = (res && res.text) || '';
		area.value = state.saved;
		paintBadge();
	});

	return E('div', { 'class': 'fla-panel' }, [
		E('div', { 'class': 'fla-panel-descr' },
			_('mixin.yaml is deep-merged into every applied profile (maps merge, rules are prepended, null deletes a key). It takes effect on the next profile apply/update.')),
		E('div', { 'class': 'fla-mixin-bar' }, [
			badge,
			E('div', { 'class': 'fla-btn-group' }, [
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button',
					'click': ui.createHandlerFn(this, () => {
						fc.validateConfig({ text: area.value }).then((res) => {
							const base = (res && res.base) || {}, merged = (res && res.merged) || {};
							result.className = 'fla-validate-result' + ((base.ok && merged.ok) ? ' is-ok' : ' is-error');
							dom.content(result, E('div', {}, [
								E('strong', {}, _('Base: %s, merged: %s').format(
									base.ok ? _('OK') : _('failed'), merged.ok ? _('OK') : _('failed'))),
								(base.errors || []).map((e) => E('div', {}, e)),
								(merged.errors || []).map((e) => E('div', {}, e))
							]));
						}).catch(fc.notifyError);
					})
				}, [ _('Validate') ]),
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button cbi-button-positive',
					'click': ui.createHandlerFn(this, () => {
						fc.run(fc.saveMixin, { text: area.value }).then(() => {
							state.saved = area.value;
							paintBadge();
							fc.notifyOk(_('Mixin saved.'));
						}).catch(fc.notifyError);
					})
				}, [ _('Save mixin') ])
			])
		]),
		area,
		result
	]);
}

/* ----------------------------------------------------------- Rules panel */

function renderRulesPanel() {
	const controller = this;
	const geoBody = E('tbody');
	const geoTable = E('table', { 'class': 'table flclash-table flclash-geo-table fla-data-table' }, [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th' }, _('Geo Rule-Set')),
			E('th', { 'class': 'th flclash-col-status' }, _('Status')),
			E('th', { 'class': 'th flclash-col-size' }, _('Size')),
			E('th', { 'class': 'th' }, _('Updated'))
		]),
		geoBody
	]);
	const geoStateLabel = E('span', { 'class': 'fla-substate' }, '—');

	const rulesBody = E('tbody');
	const search = E('input', { 'class': 'cbi-input-text fla-rule-search', 'placeholder': _('Filter rules') });

	function paintGeo(geo) {
		const files = (geo && geo.files) || [];
		const stateText = geo && geo.state ? geo.state : 'idle';
		const autoText = (geo && geo.autoUpdate !== false)
			? _('Auto update every %d h').format((geo && geo.updateHours) || 24)
			: _('Auto update off');
		dom.content(geoStateLabel, '%s · %s'.format(autoText, stateText));
		const rows = files.map((file) => E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, E('code', {}, file.name || '')),
			E('td', { 'class': 'td' }, file.exists
				? E('span', { 'class': 'label success' }, _('Ready'))
				: E('span', { 'class': 'label warning' }, _('Missing'))),
			E('td', { 'class': 'td' }, file.bytes ? fc.fmtBytes(file.bytes) : '—'),
			E('td', { 'class': 'td' }, file.updated ? fc.fmtDate(file.updated) : '—')
		]));
		dom.content(geoBody, rows.length ? rows : [ E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td flclash-empty', 'colspan': 4 }, _('No Geo rule-set data.'))
		]) ]);
	}

	// sing-box has no rule-provider API (local .srs rule-sets only), so the
	// former provider table and its update action have been removed.

	let cachedRules = [];

	function paintRules(rules, keyword) {
		const filtered = (rules || []).filter((rule) => !keyword ||
			String(rule.payload || '').toLowerCase().includes(keyword) ||
			String(rule.proxy || '').toLowerCase().includes(keyword) ||
			String(rule.type || '').toLowerCase().includes(keyword));
		const shown = filtered.slice(0, 200);
		const extra = filtered.length === 0
			? [ E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td flclash-empty', 'colspan': 3 }, _('No rules.'))
			]) ]
			: (filtered.length > 200
				? [ E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td flclash-empty', 'colspan': 3 }, _('Showing the first 200 of %d rules.').format(filtered.length))
				]) ]
				: []);
		dom.content(rulesBody, shown.map((rule) => E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, rule.type || ''),
			E('td', { 'class': 'td' }, rule.payload || ''),
			E('td', { 'class': 'td' }, rule.proxy
				? E('span', { 'class': 'label' }, rule.proxy) : '—')
		])).concat(extra));
	}

	function refresh() {
		return Promise.all([
			L.resolveDefault(fc.geoStatus(), {}),
			L.resolveDefault(fc.rules(), {})
		]).then((res) => {
			paintGeo(res[0] || {});
			cachedRules = (res[1] && res[1].rules) || [];
			paintRules(cachedRules, search.value.trim().toLowerCase());
		});
	}

	let searchTimer = null;
	search.addEventListener('input', () => {
		if (searchTimer)
			window.clearTimeout(searchTimer);
		searchTimer = window.setTimeout(() => {
			searchTimer = null;
			paintRules(cachedRules, search.value.trim().toLowerCase());
		}, 120);
	});

	refresh();

	return E('div', { 'class': 'fla-panel fla-rules-panel' }, [
		E('div', { 'class': 'fla-subcard' }, [
			E('div', { 'class': 'fla-subcard-head' }, [
				E('div', { 'class': 'fla-subcard-title' }, [
					E('h3', {}, _('GeoIP / GeoSite (.srs)')),
					geoStateLabel
				]),
				E('div', { 'class': 'fla-btn-group' }, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button',
						'click': ui.createHandlerFn(controller, () =>
							fc.run(fc.updateDnsEngineRules, {}, 120000)
								.then(() => fc.notifyOk(_('DNS rule update started.')))
								.catch(fc.notifyError))
					}, [ _('Update DNS rules') ]),
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-action',
						'click': ui.createHandlerFn(controller, () =>
							fc.run(fc.updateGeo, {}, 300000)
								.then(() => { fc.notifyOk(_('Geo rule sets updated.')); return refresh(); })
								.catch(fc.notifyError))
					}, [ _('Update Geo/.srs') ])
				])
			]),
			E('div', { 'class': 'flclash-table-wrap fla-scroll-table fla-table-compact' }, [ geoTable ])
		]),
		E('div', { 'class': 'fla-subcard' }, [
			E('div', { 'class': 'fla-subcard-head fla-rules-head' }, [
				E('div', { 'class': 'fla-subcard-title' }, E('h3', {}, _('Rules'))),
				search
			]),
			E('div', { 'class': 'flclash-table-wrap fla-scroll-table fla-bounded-table fla-rule-table' }, [
				E('table', { 'class': 'table flclash-table fla-data-table' }, [
					E('tr', { 'class': 'tr table-titles' }, [
						E('th', { 'class': 'th' }, _('Type')),
						E('th', { 'class': 'th' }, _('Rule')),
						E('th', { 'class': 'th' }, _('Outbound'))
					]),
					rulesBody
				])
			])
		])
	]);
}

/* ---------------------------------------------------------- Backup panel */

/* Every upload gets a fresh destination: a predictable /tmp name can be
 * pre-planted as a symlink by another local user. The uploader creates the
 * file with O_EXCL and luci.flclash re-checks the exact path before use. */
function snapshotUploadPath() {
	const bytes = new Uint8Array(16);
	if (window.crypto && window.crypto.getRandomValues)
		window.crypto.getRandomValues(bytes);
	else
		for (let i = 0; i < bytes.length; i++)
			bytes[i] = Math.floor(Math.random() * 256);
	let hex = '';
	for (let i = 0; i < bytes.length; i++)
		hex += ('0' + bytes[i].toString(16)).slice(-2);
	return '/tmp/flclash-upload-' + hex + '.tar.gz';
}

function renderBackupPanel() {
	const body = E('tbody');
	const controller = this;
	const fileInput = E('input', { 'type': 'file', 'style': 'display:none', 'accept': '.gz,.tgz,.tar.gz' });

	function paint(snapshots) {
		const rows = (snapshots || []).map((snap) => E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, [
				snap.name,
				String(snap.name || '').indexOf('pre-restore-') === 0
					? E('span', { 'class': 'label', 'style': 'margin-left:6px' }, _('auto')) : ''
			]),
			E('td', { 'class': 'td' }, fc.fmtBytes(snap.size)),
			E('td', { 'class': 'td' }, fc.fmtDate(snap.createdAt)),
			E('td', { 'class': 'td flclash-actions' }, [
				E('div', { 'class': 'flclash-actions-inner' }, [
					E('button', {
						'type': 'button',
				'class': 'btn cbi-button cbi-button-positive',
						'click': ui.createHandlerFn(controller, () =>
							fc.confirmBubble(_('Restore snapshot'),
								_('The current config is snapshotted before restoring “%s”. Continue?').format(snap.name),
								{ key: 'snapshot-restore:' + snap.name, confirmLabel: _('Restore') })
								.then((ok) => {
									if (!ok)
										return;
									return fc.run(fc.restoreSnapshot, { name: snap.name }, 240000)
										.then(() => { fc.notifyOk(_('Snapshot restored.')); return refresh(); })
										.catch(fc.notifyError);
								}))
					}, [ _('Restore') ]),
					E('button', {
						'type': 'button',
				'class': 'btn cbi-button cbi-button-negative',
						'click': ui.createHandlerFn(controller, () =>
							fc.confirmBubble(_('Delete snapshot'), _('Delete “%s”?').format(snap.name),
								{ key: 'snapshot-delete:' + snap.name, danger: true, confirmLabel: _('Delete') })
								.then((ok) => {
									if (!ok)
										return;
									return fc.run(fc.deleteSnapshot, { name: snap.name })
										.then(refresh).catch(fc.notifyError);
								}))
					}, [ _('Delete') ])
				])
			])
		]));
		dom.content(body, rows.length ? rows : [ E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td flclash-empty', 'colspan': 4 }, _('No snapshots. A snapshot covers config.yaml, profiles and mixin.'))
		]) ]);
	}

	function refresh() {
		return L.resolveDefault(fc.snapshots(), {}).then((res) => {
			paint((res && res.snapshots) || []);
		});
	}

	/* Upload -> rpcd upload_snapshot -> restore. */
	fileInput.addEventListener('change', () => {
		const file = fileInput.files && fileInput.files[0];
		if (!file)
			return;
		if (file.size > 24 * 1024 * 1024) {
			fc.notifyError(new Error(_('Backup exceeds 24 MiB.')));
			fileInput.value = '';
			return;
		}
		const path = snapshotUploadPath();
		ui.uploadFile(path, fileInput)
			.then(() => fc.run(fc.uploadSnapshot, { path: path }, 240000))
			.then(() => {
				fc.notifyOk(_('Snapshot uploaded and restored.'));
				return refresh();
			})
			.catch(fc.notifyError)
			.finally(() => {
				fileInput.value = '';
			});
	});

	refresh();

	return E('div', { 'class': 'fla-panel' }, [
		fileInput,
		E('div', { 'class': 'fla-subcard' }, [
			E('div', { 'class': 'fla-subcard-head' }, [
				E('div', { 'class': 'fla-subcard-title' }, E('h3', {}, _('Snapshots'))),
				E('div', { 'class': 'fla-btn-group' }, [
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button cbi-button-action',
						'click': ui.createHandlerFn(controller, () =>
							fc.run(fc.createSnapshot, { label: 'manual' }, 120000).then(refresh).catch(fc.notifyError))
					}, [ _('Create snapshot') ]),
					E('button', {
						'type': 'button',
						'class': 'btn cbi-button',
						'click': ui.createHandlerFn(controller, () => fileInput.click())
					}, [ _('Upload & restore') ]),
					E('button', { 'type': 'button',
						'class': 'btn cbi-button', 'click': ui.createHandlerFn(controller, refresh) }, [ _('Refresh') ])
				])
			]),
			E('div', { 'class': 'flclash-table-wrap fla-scroll-table fla-table-compact fla-snap-table' }, [
				E('table', { 'class': 'table flclash-table fla-data-table' }, [
					E('tr', { 'class': 'tr table-titles' }, [
						E('th', { 'class': 'th' }, _('Name')),
						E('th', { 'class': 'th' }, _('Size')),
						E('th', { 'class': 'th' }, _('Created')),
						E('th', { 'class': 'th flclash-actions' }, _('Actions'))
					]),
					body
				])
			])
		])
	]);
}

/* ------------------------------------------------------------------ view */

return view.extend({
	render: function () {
		let m, s, o, so, ss;

		m = new form.Map('flclash', _('FlClash — Advanced Settings'));

		s = m.section(form.NamedSection, 'main', 'flclash');
		s.anonymous = true;
		s.tab('runtime', _('Runtime'));
		s.tab('dnsengine', _('DNS Engine'));
		s.tab('mixin', _('Mixin'));
		s.tab('rules', _('Rules & Geo'));
		s.tab('backup', _('Snapshots'));

		o = s.taboption('runtime', form.Value, 'mem_limit', _('GOMEMLIMIT'),
			_('Soft memory cap for the Go core, e.g. 128MiB. Empty = auto-detect from RAM size.'));
		o.placeholder = 'auto';
		o.rmempty = true;

		o = s.taboption('runtime', form.Value, 'gc_percent', _('GOGC'),
			_('Go GC target in percent. Lower values trade CPU for RAM on small routers.'));
		o.placeholder = 'auto';
		o.datatype = 'range(10,200)';
		o.rmempty = true;

		o = s.taboption('runtime', form.SectionValue, '_runtime_proxy', form.NamedSection, 'proxy', 'flclash');
		ss = o.subsection;

		so = ss.option(form.Value, 'dns_port', _('Core DNS port'),
			_('sing-box internal DNS listener port (default 1053).'));
		so.datatype = 'port';
		so.placeholder = '1053';
		so.rmempty = true;

		so = ss.option(form.Value, 'routing_mark', _('Routing mark'),
			_('Netfilter / TPROXY fwmark (default 333).'));
		so.datatype = 'uinteger';
		so.placeholder = '333';
		so.rmempty = true;

		// No TUN stack selector: sing-box 1.15 replaced the gvisor/system
		// stacks with one built-in stack and 1.17 removes the option, so the
		// only honest UI is none.
		/* Split DNS（国内/国外/Bootstrap/节点域名默认 DNS）统一在「客户端设置 → 分流 DNS」管理，
		 * 本页专注于原生 DNS 引擎策略、缓存与规则订阅。 */
		o = s.taboption('dnsengine', form.SectionValue, '_dnsengine_cfg', form.NamedSection, 'dns', 'flclash');
		ss = o.subsection;

		so = ss.option(form.ListValue, 'engine_mode', _('Split mode'),
			_('compat: ask domestic first and switch to foreign when the answer has no address or only non-CN addresses. safe: unlisted names go foreign directly.'));
		so.value('compat', _('Compat'));
		so.value('safe', _('Safe'));

		so = ss.option(form.ListValue, 'foreign_via', _('Foreign upstream'),
			_('core: resolve proxied names through sing-box DNS so fake-ip and proxy rules apply. direct: use the foreign DNS list.'));
		so.value('core', _('sing-box core (fake-ip/proxy)'));
		so.value('direct', _('Foreign DNS list'));

		so = ss.option(form.Value, 'guard_port', _('DNS engine listen port'),
			_('UDP/TCP port dnsmasq forwards to (default 1055).'));
		so.datatype = 'port';
		so.placeholder = '1055';
		so.rmempty = true;

		so = ss.option(form.Value, 'cache_size', _('Cache entries'),
			_('Maximum cached answers. Each entry is roughly 200-400 bytes.'));
		so.datatype = 'range(64,500000)';
		so.placeholder = '20000';

		so = ss.option(form.Value, 'cache_lazy_ttl', _('Optimistic cache (seconds)'),
			_('Serve an expired answer while refreshing it in the background. 0 disables it. Capped at 120 to avoid stale CDN IPs.'));
		so.datatype = 'range(0,120)';
		so.placeholder = '120';

		so = ss.option(form.Value, 'concurrent', _('Concurrent upstreams'),
			_('How many upstreams in a group are queried in parallel; the first usable answer wins.'));
		so.datatype = 'range(1,4)';
		so.placeholder = '2';

		so = ss.option(form.Value, 'timeout_ms', _('Upstream timeout (ms)'));
		so.datatype = 'range(300,10000)';
		so.placeholder = '1800';

		so = ss.option(form.Value, 'learn_ttl', _('Learned route TTL (seconds)'),
			_('How long a compat-mode decision to use the foreign group is remembered. 0 disables learning.'));
		so.datatype = 'uinteger';
		so.placeholder = '259200';

		so = ss.option(form.Flag, 'block_qtypes', _('Block SOA/PTR/HTTPS queries'),
			_('Answer these request types with an empty NOERROR.'));
		so.default = '1';
		so.rmempty = false;

		so = ss.option(form.Flag, 'block_aaaa', _('Block AAAA queries'),
			_('Answer AAAA with an empty NOERROR (cached 60s). Also applied automatically when proxy IPv6 is off.'));
		so.default = '0';
		so.rmempty = false;

		so = ss.option(form.Flag, 'block_ads', _('Enable ad blocking'),
			_('Answer names from adblock and preset block sources with NODATA (empty NOERROR, 60s negative cache).'));
		so.default = '0';
		so.rmempty = false;

		so = ss.option(form.Flag, 'prefer_v4', _('Prefer IPv4'),
			_('When an A record exists, answer AAAA with an empty NOERROR.'));
		so.default = '0';
		so.rmempty = false;

		so = ss.option(form.Value, 'ecs', _('EDNS Client Subnet'),
			_('Attach this subnet to foreign queries, e.g. 2408:8888::8/56. Empty disables ECS.'));
		so.placeholder = '2408:8888::8/56';
		so.rmempty = true;
		so.validate = function (section_id, value) {
			if (!value)
				return true;
			return /^[0-9A-Fa-f:.]+(\/\d{1,3})?$/.test(value)
				? true : _('Expecting: %s').format('1.2.3.0/24');
		};

		so = ss.option(form.ListValue, 'rule_preset', _('Rule preset'),
			_('Presets fill the categories you leave empty below and are refreshed automatically. A user list always wins. Preset block lists apply only when ad blocking is enabled.'));
		so.value('loyalsoldier', _('Default: domestic + foreign (Surge rules)'));
		so.value('full', _('Domestic + foreign + block (Surge rules, block needs ad blocking)'));
		so.value('plus', _('Plus: domestic + GeoX CN union + foreign (block needs ad blocking)'));
		so.value('none', _('None'));
		so.default = 'loyalsoldier';
		so.rmempty = false;

		const presetPreview = E('div', { 'class': 'cbi-value-description', 'style': 'margin-top:4px;line-height:1.6' });
		const paintPresetPreview = (preset) => {
			const lines = [];
			if (preset === 'loyalsoldier' || preset === 'full' || preset === 'plus') {
				lines.push(_('Preset active — domestic: %s').format('https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/direct.txt'));
				lines.push(_('Preset active — foreign: %s').format('https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/proxy.txt'));
			}
			if (preset === 'plus') {
				lines.push(_('Preset active — domestic extra: %s').format('https://raw.githubusercontent.com/NSZA156/surge-geox-rules/release/geo/geosite/cn.conf'));
			}
			if (preset === 'full' || preset === 'plus') {
				lines.push(_('Preset block source (requires ad blocking above): %s').format('https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/reject.txt'));
			}
			if (!lines.length) {
				lines.push(_('No preset enabled; only manual rule sources below are used.'));
			}
			dom.content(presetPreview, lines.map((l) => E('div', { 'class': 'fla-preset-line' }, l)));
		};
		paintPresetPreview(uci.get('flclash', 'dns', 'rule_preset') || 'loyalsoldier');
		so.onchange = function (ev, section_id, value) {
			paintPresetPreview(value);
		};

		so = ss.option(form.DummyValue, '_preset_preview', _('Active preset sources'));
		so.render = function () {
			return E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Active preset sources')),
				E('div', { 'class': 'cbi-value-field' }, [ presetPreview ])
			]);
		};

		so = ss.option(form.Value, 'rule_update_hours', _('Rule refresh interval (hours)'));
		so.datatype = 'range(1,168)';
		so.placeholder = '12';

		so = ss.option(form.DynamicList, 'rule_domestic', _('Domestic rule sources'),
			_('Text / Clash / sing-box SRS lists. Entries are DIRECT unless the line carries a policy token. Preset default: https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/direct.txt'));
		so.placeholder = 'https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/direct.txt';
		so.datatype = 'url';
		so.rmempty = true;

		so = ss.option(form.DynamicList, 'rule_foreign', _('Foreign rule sources'),
			_('Listed names go to the foreign group. Preset default: https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/proxy.txt'));
		so.placeholder = 'https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/proxy.txt';
		so.datatype = 'url';
		so.rmempty = true;

		so = ss.option(form.DynamicList, 'rule_block', _('Block rule sources'),
			_('Listed names are answered with NODATA (empty NOERROR). Full preset: https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/reject.txt'));
		so.placeholder = 'https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/reject.txt';
		so.datatype = 'url';
		so.rmempty = true;

		so = ss.option(form.DynamicList, 'rule_adblock', _('Adblock rule sources'),
			_('Only active when "Enable ad blocking" is on.'));
		so.placeholder = 'https://example.com/ads.txt';
		so.datatype = 'url';
		so.rmempty = true;

		o = s.taboption('dnsengine', form.DummyValue, '_dnsengine_status');
		o.render = L.bind(renderDnsEnginePanel, this);

		o = s.taboption('mixin', form.DummyValue, '_mixin');
		o.render = L.bind(renderMixinPanel, this);

		o = s.taboption('rules', form.SectionValue, '_geo_update_cfg', form.NamedSection, 'update', 'flclash');
		ss = o.subsection;

		so = ss.option(form.Flag, 'geo_auto_update', _('Auto-update GeoIP / GeoSite (.srs)'),
			_('Periodically refresh geoip-cn.srs and geosite-cn.srs in the background.'));
		so.default = '1';
		so.rmempty = false;

		so = ss.option(form.Value, 'geo_update_hours', _('Geo refresh interval (hours)'));
		so.datatype = 'range(1,168)';
		so.placeholder = '24';
		so.depends('geo_auto_update', '1');
		so.rmempty = true;

		so = ss.option(form.Value, 'geo_mirror', _('Geo download mirror prefix'),
			_('Optional prefix such as https://ghproxy.example/; leave empty to use built-in mirrors.'));
		so.placeholder = 'https://ghproxy.example/';
		so.rmempty = true;

		o = s.taboption('rules', form.DummyValue, '_rules');
		o.render = L.bind(renderRulesPanel, this);

		o = s.taboption('backup', form.DummyValue, '_backup');
		o.render = L.bind(renderBackupPanel, this);

		return m.render().then((node) => {
			document.body.classList.add('flclash-advanced-active');

			/* Idempotent: LuCI mounts hidden tab sections asynchronously and
			 * can re-create .cbi-value nodes on data load. */
			const enhanceForm = () => {
				markFormRows(node);
				insertGroupHeading(node.querySelector('#cbi-flclash-main-mem_limit'), _('Runtime memory'), 'main-mem');
				insertGroupHeading(node.querySelector('#cbi-flclash-main-_runtime_proxy'), _('Core ports & routing'), 'main-proxy');
				insertGroupHeading(node.querySelector('#cbi-flclash-dns-engine_mode'), _('Split & upstream'), 'dns-mode');
				insertGroupHeading(node.querySelector('#cbi-flclash-dns-cache_size'), _('Cache & performance'), 'dns-cache');
				insertGroupHeading(node.querySelector('#cbi-flclash-dns-block_qtypes'), _('Query filtering & ad blocking'), 'dns-filter');
				insertGroupHeading(node.querySelector('#cbi-flclash-dns-rule_preset'), _('Rule presets & sources'), 'dns-preset');
				insertGroupHeading(node.querySelector('#cbi-flclash-main-_geo_update_cfg'), _('Geo auto-update'), 'main-geo');
			};
			enhanceForm();
			const timers = [ 120, 400, 1200 ].map((ms) => window.setTimeout(enhanceForm, ms));

			let formTimer = null;
			const formObserver = new MutationObserver(() => {
				if (formTimer)
					window.clearTimeout(formTimer);
				formTimer = window.setTimeout(enhanceForm, 60);
			});
			formObserver.observe(node, { childList: true, subtree: true });

			/* Mixin and Snapshots are immediate-action API panels with no UCI
			 * options: hide LuCI's sticky UCI Save bar there so it neither
			 * confuses users nor covers table content. */
			const menu = node.querySelector('.cbi-tabmenu');
			let lastActiveIdx = -1;
			const syncTabChrome = () => {
				enhanceForm();
				if (!menu)
					return;
				const items = Array.from(menu.children);
				const activeIdx = items.findIndex((li) =>
					li.classList.contains('cbi-tab') && !li.classList.contains('cbi-tab-disabled'));
				const noUci = activeIdx === 2 || activeIdx === 4;
				document.body.classList.toggle('fla-no-uci-bar', noUci);
				if (activeIdx !== lastActiveIdx) {
					const prevIdx = lastActiveIdx;
					lastActiveIdx = activeIdx;
					const panel = node.querySelector('.fla-dns-panel');
					if (activeIdx === 1 && prevIdx !== 1 && panel && typeof panel._refreshDns === 'function')
						panel._refreshDns();
				}
			};
			const onTabClick = () => {
				window.setTimeout(syncTabChrome, 0);
				window.setTimeout(syncTabChrome, 80);
				window.setTimeout(syncTabChrome, 350);
			};
			if (menu) {
				/* Capture phase: LuCI stops click propagation on tab <a>. */
				menu.addEventListener('click', onTabClick, true);
			}
			const tabObserver = new MutationObserver(() => syncTabChrome());
			if (menu)
				tabObserver.observe(menu, { attributes: true, attributeFilter: [ 'class' ], childList: true, subtree: true });
			syncTabChrome();

			const controller = this;
			const onLeave = () => controller.cleanup();
			controller.cleanup = function () {
				window.removeEventListener('hashchange', onLeave);
				if (menu)
					menu.removeEventListener('click', onTabClick, true);
				for (const t of timers)
					window.clearTimeout(t);
				if (formTimer)
					window.clearTimeout(formTimer);
				formObserver.disconnect();
				tabObserver.disconnect();
				document.body.classList.remove('flclash-advanced-active', 'fla-no-uci-bar');
				for (const p of node.querySelectorAll('.fla-dns-panel')) {
					if (typeof p._dispose === 'function')
						p._dispose();
				}
				fc.cancelAllTasks();
			};
			window.addEventListener('hashchange', onLeave);

			/* The `.flclash-client` marker reuses the tested form-row, switch,
			 * group-heading and SectionValue flattening primitives; all custom
			 * panel rules live under `.flclash-advanced` / body scope. */
			return E('div', { 'class': 'flclash-client flclash-advanced' }, [
				E('link', { 'rel': 'stylesheet', 'href': L.env.flclashCssUrl || L.resource('flclash.css') }),
				node,
				E('div', { 'class': 'flc-bottom-spacer', 'aria-hidden': 'true' })
			]);
		});
	}
});
