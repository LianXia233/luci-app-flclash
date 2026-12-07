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

/* ------------------------------------------------------- DNS engine panel */

function renderDnsEnginePanel() {
	const self = this;
	const container = E('div', { 'class': 'cbi-section' });
	const status = E('div', { 'class': 'cbi-section-descr' });
	const sourceBox = E('div', {});
	const queryBox = E('div', {});
	const search = E('input', {
		'class': 'cbi-input-text', 'type': 'search',
		'placeholder': _('Filter domain / client / upstream'), 'style': 'min-width:18em'
	});
	const name = E('input', { 'class': 'cbi-input-text', 'placeholder': 'example.com', 'style': 'width:14em' });
	const type = E('select', { 'class': 'cbi-input-select' });
	for (const item of [ 'A', 'AAAA', 'CNAME', 'TXT', 'MX', 'NS', 'SRV', 'HTTPS' ])
		type.appendChild(E('option', { 'value': item }, item));

	const chip = (value, color) => E('span', {
		'class': 'cbi-button cbi-button-' + (color || 'neutral'),
		'style': 'padding:1px 6px;font-size:90%'
	}, value);

	const table = (headers, rows) => {
		if (!rows.length)
			return E('div', { 'class': 'cbi-section-descr' }, _('No data yet.'));
		return E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, headers.map((h) => E('th', { 'class': 'th' }, h))),
			...rows.map((cells) => E('tr', { 'class': 'tr' },
				cells.map((cell) => E('td', { 'class': 'td' }, cell))))
		]);
	};

	const fmtTime = (unix) => {
		try { return new Date((unix || 0) * 1000).toLocaleTimeString(); }
		catch (error) { return '—'; }
	};

	const run = (call, params, message) => fc.run(call, params || {}).then(() => {
		fc.notifyOk(message);
		return refresh();
	}).catch(fc.notifyError);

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

			dom.content(status, [
				E('p', {}, [
					data.running ? chip(_('Running'), 'positive') : chip(_('Stopped'), 'negative'),
					' ', _('Listen'), ': ', E('code', {}, data.listen || '—'),
					' · ', _('Core'), ': ', E('code', {}, data.core || '—'),
					' · ', _('Mode'), ': ', cfg.mode || '—',
					' · ', _('Foreign via'), ': ', cfg.foreign_via || '—'
				]),
				E('p', {}, _('Cache') + ': ' + (cache.entries || 0) + ' / ' + (cache.capacity || 0) +
					' · ' + _('Hit rate') + ': ' + hitRate + '%' +
					' · ' + _('Queries') + ': ' + (audit.total || 0) +
					' · ' + _('Blocked') + ': ' + (audit.blocked || 0) +
					' · ' + _('Direct') + ': ' + (audit.domestic || 0) +
					' · ' + _('Proxy') + ': ' + (audit.foreign || 0) +
					' · ' + _('Failed') + ': ' + (audit.failed || 0)),
				E('p', {}, _('Rules') + ': ' + _('domestic') + ' ' + (ruleCounts.domestic || 0) +
					', ' + _('foreign') + ' ' + (ruleCounts.foreign || 0) +
					', ' + _('block') + ' ' + (ruleCounts.block || 0) +
					', ' + _('adblock') + ' ' + (ruleCounts.adblock || 0) +
					', CN CIDR ' + (ruleCounts.cn_ips || 0) +
					' · ' + _('Learned') + ': ' + (data.learned || 0)),
				E('p', {}, _('proxy-server-nameserver') + ': ' +
					((cfg.airport_proxy_dns && cfg.airport_proxy_dns.length)
						? _('机场下发（直连隔离）: %s').format(cfg.airport_proxy_dns.join(', '))
						: ((cfg.proxy_dns && cfg.proxy_dns.length)
							? _('默认设置: %s').format(cfg.proxy_dns.join(', '))
							: _('未指定（跟随国内 DNS 直连解析）')))),
				data.last_error ? E('p', { 'class': 'alert-message warning' }, data.last_error) : '',
				data.rule_update && data.rule_update.error
					? E('p', { 'class': 'alert-message warning' }, data.rule_update.error) : ''
			]);

			const upstreams = [].concat(data.domestic || [], data.foreign || []);
			dom.content(sourceBox, [
				E('h3', {}, _('Upstreams')),
				table(
					[ _('Tag'), _('Address'), _('Avg'), _('OK'), _('Fail'), _('Last error') ],
					upstreams.map((up) => [
						up.tag || '—',
						E('code', {}, up.addr || '—'),
						(up.avg_ms || 0) + ' ms',
						String(up.success || 0),
						String(up.failure || 0),
						up.last_error || '—'
					])
				),
				E('h3', {}, _('Rule sources')),
				table(
					[ _('Category'), _('URL'), _('Rules'), _('Updated'), _('Error') ],
					(data.sources || []).map((source) => [
						source.category || '—',
						E('code', { 'style': 'word-break:break-all' }, source.url || '—'),
						String(source.rules || 0),
						source.updated ? fmtTime(source.updated) : '—',
						source.error || '—'
					])
				)
			]);

			const list = (queries && queries.queries) || [];
			dom.content(queryBox, [
				E('h3', {}, _('Recent queries')),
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
					])
				)
			]);
		}).catch((error) => {
			dom.content(status, E('div', { 'class': 'alert-message error' },
				error && error.message ? error.message : String(error)));
		});
	};

	dom.content(container, [
		E('div', { 'class': 'cbi-section-descr' },
			_('The native Rust/Tokio engine answers every DNS query of this plugin: split, cache, rules, ad blocking, ECS and failover. Changes apply within ~2 seconds; no service restart is needed.')),
		status,
		E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('Filter')),
			E('div', {}, [ search, ' ',
				E('button', { 'type': 'button', 'class': 'btn cbi-button', 'click': ui.createHandlerFn(self, refresh) }, _('Refresh')),
				' ',
				E('button', {
					'type': 'button', 'class': 'btn cbi-button cbi-button-negative',
					'click': ui.createHandlerFn(self, () => run(fc.flushDnsEngine, {}, _('Cache cleared.')))
				}, _('Clear cache')),
				' ',
				E('button', {
					'type': 'button', 'class': 'btn cbi-button',
					'click': ui.createHandlerFn(self, () => run(fc.reloadDnsEngine, {}, _('Engine reloaded.')))
				}, _('Reload')),
				' ',
				E('button', {
					'type': 'button', 'class': 'btn cbi-button',
					'click': ui.createHandlerFn(self, () => run(fc.updateDnsEngineRules, {}, _('Rule update started.')))
				}, _('Update rules'))
			])
		]),
		E('div', { 'class': 'cbi-value' }, [
			E('label', { 'class': 'cbi-value-title' }, _('Resolve now')),
			E('div', {}, [ name, ' ', type, ' ',
				E('button', {
					'type': 'button', 'class': 'btn cbi-button cbi-button-action',
					'click': ui.createHandlerFn(self, () => {
						const host = String(name.value || '').trim();
						if (!host)
							return;
						fc.run(fc.resolveDnsEngine, { name: host, type: type.value }).then((result) => {
							const answer = (result && result.answers && result.answers.length)
								? result.answers.join(', ')
								: ((result && result.rcode === 3) ? 'NXDOMAIN' : _('No answer'));
							ui.addNotification(null, E('p', {}, [
								E('strong', {}, host + ' ' + type.value + ' → '), answer,
								' · ', (result && result.group) || '—',
								' · ', (result && result.upstream) || '—',
								' · ', String((result && result.elapsed_ms) || 0) + ' ms'
							]));
						}).catch(fc.notifyError);
					})
				}, _('Resolve'))
			])
		]),
		sourceBox,
		queryBox
	]);

	let timer = null;
	const start = () => { timer = window.setTimeout(() => { refresh().finally(start); }, 5000); };
	refresh().finally(start);
	this.rendered = this.rendered || {};
	this.rendered.dnsEngine = () => {
		if (timer)
			window.clearTimeout(timer);
		timer = null;
	};

	return container;
}

/* ----------------------------------------------------------- Mixin panel */

function renderMixinPanel() {
	const area = E('textarea', {
		'class': 'cbi-input-textarea flclash-mono',
		'rows': 14,
		'placeholder': '# 例：\ndns:\n  enhanced-mode: fake-ip\nrules:\n  - DOMAIN-SUFFIX,example.com,DIRECT',
		'style': 'width:100%;max-height:45vh;resize:vertical'
	});
	const badge = E('span', { 'class': 'label' });
	const result = E('div', { 'class': 'cbi-section-descr' });
	const state = { saved: '' };

	function paintBadge() {
		dom.content(badge, area.value === state.saved ? _('Saved') : _('Unsaved changes'));
	}

	area.addEventListener('input', paintBadge);

	L.resolveDefault(fc.mixin(), {}).then((res) => {
		state.saved = (res && res.text) || '';
		area.value = state.saved;
		paintBadge();
	});

	return E('div', { 'class': 'cbi-map' }, [
		E('div', { 'class': 'cbi-section-descr' },
			_('mixin.yaml is deep-merged into every applied profile (maps merge, rules are prepended, null deletes a key). It takes effect on the next profile apply/update.')),
		E('div', { 'class': 'flclash-toolbar' }, [ badge, E('span', { 'class': 'flclash-fill' }), result ]),
		area,
		E('div', { 'class': 'right', 'style': 'margin-top:8px' }, [
			E('button', {
				'type': 'button',
				'class': 'btn',
				'click': ui.createHandlerFn(this, () => {
					fc.validateConfig({ text: area.value }).then((res) => {
						const base = (res && res.base) || {}, merged = (res && res.merged) || {};
						dom.content(result, E('div', {}, [
							E('strong', {}, _('Base: %s, merged: %s').format(
								base.ok ? _('OK') : _('failed'), merged.ok ? _('OK') : _('failed'))),
							(base.errors || []).map((e) => E('div', {}, e)),
							(merged.errors || []).map((e) => E('div', {}, e))
						]));
					}).catch(fc.notifyError);
				})
			}, [ _('Validate') ]),
			' ',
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
	]);
}

/* ----------------------------------------------------------- Rules panel */

function renderRulesPanel() {
	const controller = this;
	const geoBody = E('tbody');
	const geoTable = E('table', { 'class': 'table flclash-table' }, [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th flclash-col-mid' }, _('Geo Rule-Set')),
			E('th', { 'class': 'th flclash-col-narrow' }, _('Status')),
			E('th', { 'class': 'th flclash-col-narrow' }, _('Size')),
			E('th', { 'class': 'th' }, _('Updated'))
		]),
		geoBody
	]);
	const geoStateLabel = E('span', { 'class': 'cbi-section-descr' }, '—');

	const body = E('tbody');
	const table = E('table', { 'class': 'table flclash-table' }, [
		E('tr', { 'class': 'tr table-titles' }, [
			E('th', { 'class': 'th flclash-col-mid' }, _('Provider')),
			E('th', { 'class': 'th flclash-col-narrow' }, _('Vehicle')),
			E('th', { 'class': 'th flclash-col-narrow' }, _('Behavior')),
			E('th', { 'class': 'th flclash-col-narrow' }, _('Rules')),
			E('th', { 'class': 'th' }, _('Updated')),
			E('th', { 'class': 'th flclash-actions' }, '')
		]),
		body
	]);
	const rulesBody = E('tbody');
	const search = E('input', { 'class': 'cbi-input-text', 'placeholder': _('Filter rules'), 'style': 'min-width:14rem' });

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

	function paintProviders(providers) {
		const rows = (providers || []).map((provider) => E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td' }, provider.name),
			E('td', { 'class': 'td' }, provider.vehicleType || ''),
			E('td', { 'class': 'td' }, provider.behavior || ''),
			E('td', { 'class': 'td' }, provider.ruleCount != null ? String(provider.ruleCount) : '—'),
			E('td', { 'class': 'td' }, provider.updatedAt ? fc.fmtDate(provider.updatedAt) : '—'),
			E('td', { 'class': 'td cbi-section-actions' },
				String(provider.vehicleType || '').toUpperCase() === 'HTTP' ? E('button', {
					'type': 'button',
				'class': 'btn cbi-button',
					'click': ui.createHandlerFn(controller, () =>
						fc.run(fc.updateRuleProvider, { name: provider.name }, 120000)
							.then(() => refresh()).catch(fc.notifyError))
				}, [ _('Update') ]) : '')
		]));
		dom.content(body, rows.length ? rows : [ E('tr', { 'class': 'tr' }, [
			E('td', { 'class': 'td flclash-empty', 'colspan': 6 }, _('No rule providers (sing-box uses local .srs rule sets).'))
		]) ]);
	}

	let cachedRules = [];

	function paintRules(rules, keyword) {
		const filtered = (rules || []).filter((rule) => !keyword ||
			String(rule.payload || '').toLowerCase().includes(keyword) ||
			String(rule.proxy || '').toLowerCase().includes(keyword) ||
			String(rule.type || '').toLowerCase().includes(keyword));
		const shown = filtered.slice(0, 200);
		const extra = filtered.length === 0
			? [ E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td', 'colspan': 3 }, _('No rules.'))
			]) ]
			: (filtered.length > 200
				? [ E('tr', { 'class': 'tr' }, [
					E('td', { 'class': 'td', 'colspan': 3 }, _('Showing the first 200 of %d rules.').format(filtered.length))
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
			L.resolveDefault(fc.ruleProviders(), {}),
			L.resolveDefault(fc.rules(), {})
		]).then((res) => {
			paintGeo(res[0] || {});
			paintProviders((res[1] && res[1].providers) || []);
			cachedRules = (res[2] && res[2].rules) || [];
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

	return E('div', { 'class': 'cbi-map' }, [
		E('div', { 'class': 'cbi-section' }, [
			E('div', { 'class': 'flclash-toolbar' }, [
				E('h3', { 'style': 'margin:0' }, _('GeoIP / GeoSite (.srs)')),
				geoStateLabel,
				E('span', { 'class': 'flclash-fill' }),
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
			]),
			geoTable
		]),
		E('div', { 'class': 'cbi-section' }, [ table ]),
		E('div', { 'class': 'flclash-toolbar', 'style': 'margin-top:14px' }, [
			E('h3', { 'style': 'margin:0;flex:1 1 auto' }, _('Rules')),
			search
		]),
		E('table', { 'class': 'table flclash-table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th flclash-col-narrow' }, _('Type')),
				E('th', { 'class': 'th' }, _('Rule')),
				E('th', { 'class': 'th flclash-col-mid' }, _('Outbound'))
			]),
			rulesBody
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

	return E('div', { 'class': 'cbi-map' }, [
		fileInput,
		E('div', { 'class': 'flclash-toolbar' }, [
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
		]),
		E('table', { 'class': 'table flclash-table', 'style': 'margin-top:10px' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Name')),
				E('th', { 'class': 'th flclash-col-narrow' }, _('Size')),
				E('th', { 'class': 'th flclash-col-mid' }, _('Created')),
				E('th', { 'class': 'th flclash-actions' }, '')
			]),
			body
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
		s.tab('rules', _('Rules & Providers'));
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
		/* Split DNS（从「客户端设置」迁入，统一由本页管理）：
		 * split/domestic/foreign/bootstrap 存 UCI，由后端在生成 sing-box
		 * 配置时注入；Enhanced mode 仍直接写入 config.yaml 的 dns 块。 */
		o = s.taboption('dnsengine', form.SectionValue, '_dns_split', form.NamedSection, 'dns', 'flclash');
		ss = o.subsection;

		so = ss.option(form.Flag, 'split', _('启用分流域名解析'),
			_('国内与私有域名使用国内 DNS，其余使用国外 DNS。Fake-IP 已禁用，内核固定 Redir-Host。'));
		so.default = '1';
		so.rmempty = false;

		so = ss.option(form.DynamicList, 'domestic_dns', _('国内 DNS 服务器'));
		so.placeholder = 'https://223.5.5.5/dns-query';
		so.validate = function (section_id, value) {
			return (!value || /^(https?|tls|quic):\/\/[^\s]+$/.test(value) || validPlainIp(value))
				? true : _('Expecting: %s').format(_('DNS server URL or IP'));
		};
		so.depends('split', '1');
		so.rmempty = true;

		so = ss.option(form.DynamicList, 'foreign_dns', _('国外 DNS 服务器'));
		so.placeholder = 'https://1.1.1.1/dns-query';
		so.validate = function (section_id, value) {
			return (!value || /^(https?|tls|quic):\/\/[^\s]+$/.test(value) || validPlainIp(value))
				? true : _('Expecting: %s').format(_('DNS server URL or IP'));
		};
		so.depends('split', '1');
		so.rmempty = true;

		so = ss.option(form.DynamicList, 'bootstrap_dns', _('Bootstrap DNS（纯 IP）'));
		so.placeholder = '223.5.5.5';
		so.validate = function (section_id, value) {
			return (!value || validPlainIp(value))
				? true : _('Expecting: %s').format(_('plain IP address'));
		};
		so.depends('split', '1');
		so.rmempty = true;

		so = ss.option(form.DynamicList, 'proxy_dns', _('节点域名默认 DNS（proxy-server-nameserver）'),
			_('直连走国内 DNS，不进代理，避免循环依赖；各机场下发的专用解析器互相隔离，仅解析当前机场节点域名。机场未下发时使用此列表（留空则用国内 DNS）。'));
		so.placeholder = 'https://223.5.5.5/dns-query';
		so.validate = function (section_id, value) {
			return (!value || /^(https?|tls|quic):\/\/[^\s]+$/.test(value) || validPlainIp(value))
				? true : _('Expecting: %s').format(_('DNS server URL or IP'));
		};
		so.depends('split', '1');
		so.rmempty = true;

		/* Native DNS engine: UCI-backed fields plus a live status/query panel.
		 * Every option is read by the Rust supervisor within ~2 s, so no
		 * restart or API apply is involved. */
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
			_('Serve an expired answer while refreshing it in the background. 0 disables it.'));
		so.datatype = 'uinteger';
		so.placeholder = '604800';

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
			_('Answer AAAA with an empty NOERROR. Use on IPv4-only networks.'));
		so.default = '0';
		so.rmempty = false;

		so = ss.option(form.Flag, 'block_ads', _('Enable ad blocking'),
			_('Answer names from the adblock rule sources with NXDOMAIN.'));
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
			_('Presets fill the categories you leave empty below and are refreshed automatically. A user list always wins.'));
		so.value('loyalsoldier', _('Default: domestic + foreign (Surge rules)'));
		so.value('full', _('Domestic + foreign + block (Surge rules)'));
		so.value('none', _('None'));
		so.default = 'loyalsoldier';
		so.rmempty = false;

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
			_('Listed names are answered with NXDOMAIN. Full preset: https://raw.githubusercontent.com/Loyalsoldier/surge-rules/release/reject.txt'));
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

		return m.render().then((node) => E('div', {}, [
			E('link', { 'rel': 'stylesheet', 'href': L.env.flclashCssUrl || L.resource('flclash.css') }),
			node
		]));
	}
});
