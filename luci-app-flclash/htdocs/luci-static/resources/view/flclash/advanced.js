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

/* ------------------------------------------------------------- DNS panel */

function renderDnsPanel() {
	const container = E('div', { 'class': 'cbi-section' });
	const result = E('div', { 'class': 'cbi-section-descr' });
	const inputs = {};
	const self = this;

	const build = (config) => {
		const dns = (config && config.dns) || {};
		const lines = (value) => Array.isArray(value) ? value.join('\n') : String(value || '');
		const bool = (value) => value === true || value === '1' || value === 1;

		const area = (key, label, desc, rows) => {
			const input = E('textarea', {
				'class': 'cbi-input-textarea', 'rows': rows || 6, 'wrap': 'soft',
				'style': 'width:100%;font-family:monospace;white-space:pre-wrap;overflow-wrap:anywhere'
			});
			input.value = lines(dns[key]);
			inputs[key] = input;
			return E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, label),
				E('div', {}, [ input, desc ? E('small', {}, desc) : '' ])
			]);
		};

		const flag = (key, label, checked) => {
			const input = E('input', { 'type': 'checkbox' });
			input.checked = !!checked;
			inputs[key] = input;
			return E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, label), input
			]);
		};

		const policyInput = E('textarea', {
			'class': 'cbi-input-textarea', 'rows': 8,
			'style': 'width:100%;font-family:monospace',
			'placeholder': 'example.org=https://1.1.1.1/dns-query\n*.cn=https://223.5.5.5/dns-query,https://doh.pub/dns-query'
		});
		const policy = dns['nameserver-policy'] || {};
		const policyLines = [];
		for (const domain of Object.keys(policy))
			policyLines.push(domain + '=' + (Array.isArray(policy[domain]) ? policy[domain].join(',') : policy[domain]));
		policyInput.value = policyLines.join('\n');
		inputs['_policy'] = policyInput;

		const ff = dns['fallback-filter'] || {};
		const ipcidrInput = E('textarea', {
			'class': 'cbi-input-textarea', 'rows': 3, 'style': 'width:100%;font-family:monospace'
		});
		ipcidrInput.value = lines(ff.ipcidr);
		inputs['_ff_ipcidr'] = ipcidrInput;
		const domainInput = E('textarea', {
			'class': 'cbi-input-textarea', 'rows': 3, 'style': 'width:100%;font-family:monospace'
		});
		domainInput.value = lines(ff.domain);
		inputs['_ff_domain'] = domainInput;
		const geoCodeInput = E('input', { 'class': 'cbi-input-text', 'style': 'width:6em' });
		geoCodeInput.value = ff['geoip-code'] || 'CN';
		inputs['_ff_code'] = geoCodeInput;

		dom.content(container, [
			area('fallback', _('Foreign fallback DNS'), null, 6),
			area('direct-nameserver', _('Direct nameserver'), _('Resolves domains kept out of Fake-IP.'), 6),
			area('proxy-server-nameserver', _('Proxy-server nameserver'), _('Resolves node hostnames without loops.'), 6),
			area('default-nameserver', _('Bootstrap DNS (plain IPs)'), null, 6),
			area('fake-ip-filter', _('Fake-IP filter'), null, 6),
			flag('ipv6', _('DNS resolves AAAA'), bool(dns.ipv6)),
			E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('nameserver-policy')), policyInput
			]),
			E('h3', {}, _('Fallback filter')),
			flag('_ff_geoip', _('Filter foreign results by GeoIP'), ff.geoip !== false),
			E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, _('GeoIP code')), geoCodeInput ]),
			E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, _('Polluted CIDRs')), ipcidrInput ]),
			E('div', { 'class': 'cbi-value' }, [ E('label', { 'class': 'cbi-value-title' }, _('Force fallback domains')), domainInput ]),
			result,
			E('div', { 'class': 'right' }, [
				E('button', {
					'type': 'button',
				'class': 'btn cbi-button cbi-button-positive',
					'click': ui.createHandlerFn(self, () => save())
				}, [ _('Save DNS') ])
			])
		]);
	};

	const splitList = (value) => fc.textToList(value);

	function save() {
		const policy = {};
		for (const rawLine of String(inputs['_policy'].value || '').split(/[\r\n]+/)) {
			const line = rawLine.trim();
			if (!line)
				continue;
			const eq = line.indexOf('=');
			if (eq <= 0)
				continue;
			const domain = line.slice(0, eq).trim();
			const servers = splitList(line.slice(eq + 1));
			if (domain && servers.length)
				policy[domain] = servers;
		}
		const patch = {
			'fallback': splitList(inputs['fallback'].value),
			'direct-nameserver': splitList(inputs['direct-nameserver'].value),
			'proxy-server-nameserver': splitList(inputs['proxy-server-nameserver'].value),
			'default-nameserver': splitList(inputs['default-nameserver'].value),
			'fake-ip-filter': splitList(inputs['fake-ip-filter'].value),
			'ipv6': inputs['ipv6'].checked,
			'nameserver-policy': policy,
			'fallback-filter': {
				'geoip': inputs['_ff_geoip'].checked,
				'geoip-code': (inputs['_ff_code'].value || 'CN').trim(),
				'ipcidr': splitList(inputs['_ff_ipcidr'].value),
				'domain': splitList(inputs['_ff_domain'].value)
			}
		};
		return fc.run(fc.saveDns, { dns: patch }).then(() => {
			fc.notifyOk(_('DNS advanced settings saved.'));
			dom.content(result, '');
		}).catch((error) => {
			dom.content(result, '');
			fc.notifyError(error);
		});
	}

	fc.dnsConfig().then((config) => build(config || {})).catch((error) => {
		dom.content(container, E('div', { 'class': 'alert-message error' },
			error && error.message ? error.message : String(error)));
	});

	return E('div', { 'class': 'cbi-map' }, [
		E('div', { 'class': 'cbi-section-descr' },
			_('These fields are merged into the dns: block of the active profile; the split DNS lists on the client page are never overwritten.')),
		container
	]);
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
	const controller = this;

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
			L.resolveDefault(fc.ruleProviders(), {}),
			L.resolveDefault(fc.rules(), {})
		]).then((res) => {
			paintProviders((res[0] && res[0].providers) || []);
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

	return E('div', { 'class': 'cbi-map' }, [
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
		let m, s, o, so, ss, enhancedOption;

		m = new form.Map('flclash', _('FlClash — Advanced Settings'));

		s = m.section(form.NamedSection, 'main', 'flclash');
		s.anonymous = true;
		s.tab('runtime', _('Runtime'));
		s.tab('dns', _('DNS Advanced'));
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

		// No TUN stack selector: sing-box 1.15 replaced the gvisor/system
		// stacks with one built-in stack and 1.17 removes the option, so the
		// only honest UI is none.
		/* Split DNS（从「客户端设置」迁入，统一由本页管理）：
		 * split/domestic/foreign/bootstrap 存 UCI，由后端在生成 sing-box
		 * 配置时注入；Enhanced mode 仍直接写入 config.yaml 的 dns 块。 */
		o = s.taboption('dns', form.SectionValue, '_dns_split', form.NamedSection, 'dns', 'flclash');
		ss = o.subsection;

		so = ss.option(form.Flag, 'split', _('启用分流域名解析'),
			_('国内与私有域名使用国内 DNS，其余使用国外 DNS。'));
		so.default = '1';
		so.rmempty = false;

		so = ss.option(form.ListValue, '_enhanced_mode', _('DNS 解析模式'));
		enhancedOption = so;
		so.value('fake-ip', _('Fake-IP'));
		so.value('redir-host', _('Redir-Host'));
		so.value('mixed', _('Mixed'));
		so.cfgvalue = function () {
			return (this._current || 'redir-host');
		};
		so.write = function (section_id, value) {
			const option = this;
			const previous = option._current || 'redir-host';
			return fc.run(fc.saveDns, { dns: { 'enhanced-mode': value } }).then(() => {
				option._current = value;
			}).catch((error) => {
				option._current = previous;
				const uiEl = typeof option.getUIElement === 'function' ? option.getUIElement(section_id) : null;
				if (uiEl && typeof uiEl.setValue === 'function')
					uiEl.setValue(previous);
				fc.notifyError(error);
				return Promise.reject(error);
			});
		};
		so.depends('split', '1');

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

		o = s.taboption('dns', form.DummyValue, '_dnsadv');
		o.render = L.bind(renderDnsPanel, this);

		o = s.taboption('mixin', form.DummyValue, '_mixin');
		o.render = L.bind(renderMixinPanel, this);

		o = s.taboption('rules', form.DummyValue, '_rules');
		o.render = L.bind(renderRulesPanel, this);

		o = s.taboption('backup', form.DummyValue, '_backup');
		o.render = L.bind(renderBackupPanel, this);

		/* Enhanced-mode 现值来自 API，渲染前同步一次。 */
		return L.resolveDefault(fc.getConfig(), {}).then((cfg) => {
			const dnsMode = (cfg && cfg.dns && cfg.dns.mode) ? cfg.dns.mode : null;
			if (dnsMode)
				enhancedOption._current = dnsMode;
			return m.render();
		}).then((node) => E('div', {}, [
			E('link', { 'rel': 'stylesheet', 'href': L.env.flclashCssUrl || L.resource('flclash.css') }),
			node
		]));
	}
});
