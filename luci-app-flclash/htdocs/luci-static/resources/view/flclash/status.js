/*
 * FlClash — Service Status.
 *
 * Live page modeled after luci-app-homeproxy/status.js: L.Poll drives the
 * status snapshot, the connectivity table and the log tail. Everything goes
 * through the rpcd object; no direct HTTP from the browser.
 */
'use strict';
'require view';
'require poll';
'require ui';
'require dom';
'require flclash.compat';
'require flclash as fc';

const LOG_LINES = 160;

function stylesheet() {
	return E('link', { 'rel': 'stylesheet', 'href': L.env.flclashCssUrl || L.resource('flclash.css') });
}

function chip(ok, okText, badText) {
	return E('span', { 'class': 'label ' + (ok ? 'success' : 'warning') }, ok ? okText : (badText || okText));
}

function takeoverLabel(state) {
	switch (state) {
	case 'tun':
		return _('TUN');
	case 'on':
	case 'redirect':
	case 'tproxy':
		return _('REDIRECT / TPROXY');
	default:
		return _('Off');
	}
}

function kv(label, value, extra) {
	return E('div', {}, [
		E('span', { 'class': 'flclash-k' }, label),
		E('span', { 'class': 'flclash-v' }, value),
		extra || ''
	]);
}

return view.extend({
	render: function () {
		const controller = this;

		/* ------------------------------------------------------- service card */
		const svcBadges = E('div', { 'class': 'flclash-badges' }, _('Collecting data...'));
		const svcButtons = E('div', { 'class': 'flclash-actions-inner' });

		function paintService(status) {
			const running = !!(status && status.running);
			const enabled = !!(status && status.enabled);
			const api = !!(status && status.api_running);
			dom.content(svcBadges, [
				chip(running, _('Core running'), _('Core stopped')),
				chip(enabled, _('Boot enabled'), _('Boot disabled')),
				chip(api, _('API running'), _('API stopped')),
				E('span', { 'class': 'label' }, _('Core: %s').format((status && status.core_type) || 'mihomo')),
				E('span', { 'class': 'label' }, _('Takeover: %s').format(takeoverLabel(status && status.takeover))),
				E('span', { 'class': 'flclash-v' }, _('Uptime: %s').format(fc.fmtDuration(status && status.uptime)))
			]);
			dom.content(svcButtons, [
				E('button', {
					'class': 'btn cbi-button ' + (running ? '' : 'cbi-button-positive'),
					'click': ui.createHandlerFn(controller, () =>
						fc.run(fc.setService, { action: running ? 'stop' : 'start' }).then(refreshAll).catch(fc.notifyError))
				}, [ running ? _('Stop core') : _('Start core') ]),
				E('button', {
					'class': 'btn cbi-button',
					'click': ui.createHandlerFn(controller, () =>
						fc.run(fc.setService, { action: 'restart' }).then(refreshAll).catch(fc.notifyError))
				}, [ _('Restart service') ]),
				E('button', {
					'class': 'btn cbi-button cbi-button-action',
					'click': ui.createHandlerFn(controller, () => fc.openWebui())
				}, [ _('Open WebUI') ]),
				E('button', {
					'class': 'btn cbi-button',
					'click': ui.createHandlerFn(controller, () =>
						fc.run(fc.flushDns).then(() => fc.notifyOk(_('DNS cache flushed.'))).catch(fc.notifyError))
				}, [ _('Flush DNS') ])
			]);
		}

		/* ---------------------------------------------------- connectivity */
		/* Plain divs, not a <table>: themes switch tables to a card layout
		 * below ~600px, which turned every site into four stacked label/value
		 * pairs. With a grid the URL sits under the site name at any width. */
		const connStatus = {};
		const connRows = fc.SITES.map((site) => {
			const state = E('strong', { 'class': 'flclash-conn-state' }, '-');
			const latency = E('span', { 'class': 'flclash-conn-latency' }, '-');
			connStatus[site.type] = { state, latency };
			return E('div', { 'class': 'flclash-conn-row' }, [
				E('div', { 'class': 'flclash-conn-name' }, [
					site.name,
					E('a', {
						'class': 'flclash-conn-url', 'href': site.url,
						'target': '_blank', 'rel': 'noreferrer noopener'
					}, site.url)
				]),
				state,
				latency
			]);
		});
		const connTable = E('div', { 'class': 'flclash-conn' }, [
			E('div', { 'class': 'flclash-conn-head' }, [
				E('span', {}, _('Website')),
				E('span', {}, _('Connectivity')),
				E('span', {}, _('Latency'))
			])
		].concat(connRows));

		function paintOne(result) {
			const elements = result ? connStatus[result.site] : null;
			if (!elements)
				return;
			if (result.result) {
				elements.state.style.setProperty('color', 'green');
				dom.content(elements.state, _('Success'));
				dom.content(elements.latency, _('%d ms').format(result.latency_ms || 0));
			} else {
				elements.state.style.setProperty('color', '#d9534f');
				dom.content(elements.state, result.timed_out ? _('Timed out') : _('Failed'));
				dom.content(elements.latency, '-');
			}
		}

		/* One probe per site, all in flight at once: a dead site no longer
		 * blocks the five others behind a sequential timeout. */
		function runTests() {
			for (const site of fc.SITES) {
				const elements = connStatus[site.type];
				elements.state.style.setProperty('color', 'currentcolor');
				elements.state.style.opacity = '.6';
				dom.content(elements.state, _('Testing...'));
				dom.content(elements.latency, '-');
			}
			return Promise.all(fc.SITES.map((site) =>
				L.resolveDefault(fc.connectivity({ site: site.type }), { results: [] })
					.then((res) => (res && res.results) ? res.results.forEach(paintOne) : null)
					.catch(() => paintOne({ site: site.type, result: false }))
			)).then(() => {
				for (const site of fc.SITES)
					connStatus[site.type].state.style.opacity = '';
			});
		}

		/* ------------------------------------------------------- outbound IP */
		const outboundNode = E('div', {}, _('Collecting data...'));

		function paintOutbound(status) {
			const outbound = status && status.outbound;
			if (!outbound) {
				dom.content(outboundNode, E('span', { 'class': 'flclash-empty' },
					_('Outbound information is unavailable while flclash-api is stopped.')));
				return;
			}
			const quality = outbound.quality || {};
			const caption = outbound.country ? ((outbound.country || '') + (outbound.org ? ' · ' + outbound.org : '')) : '';
			dom.content(outboundNode, E('div', { 'class': 'flclash-kv' }, [
				kv(_('IPv4'), outbound.ip || '—',
					caption ? E('small', { 'class': 'flclash-v', 'style': 'opacity:.7' }, caption) : ''),
				kv(_('IPv6'), outbound.ip6 || '—'),
				kv(_('Quality'), (quality.type || quality.level)
					? '%s · %s'.format(quality.type || '—', quality.level || '—') : '—'),
				kv(_('ISP'), (outbound.ipinfo && outbound.ipinfo.isp) || '—')
			]));
		}

		/* ------------------------------------------------- versions & updates */
		const versionNode = E('div', {});
		const updateLog = E('pre', {
			'class': 'flclash-mono',
			'style': 'background:rgba(0,0,0,.06);border-radius:8px;padding:10px;max-height:220px;overflow:auto;white-space:pre-wrap;margin:0'
		});
		/* Hidden until an update actually starts: an always-rendered empty
		 * cbi-section used to leave a blank card on the page. */
		const updateSection = E('div', { 'class': 'cbi-section', 'style': 'display:none;margin-top:8px' }, [ updateLog ]);
		let updatePolling = false;

		function paintVersions(versions, status) {
			const geoip = (versions && versions.geoip) || null;
			const geosite = (versions && versions.geosite) || null;
			const api = (status && status.api_version) || (versions && versions.api) || '—';
			const core = (status && status.core_version) || '';
			dom.content(versionNode, E('div', { 'class': 'flclash-kv' }, [
				kv(_('API'), api),
				kv(_('mihomo'), (versions && versions.mihomo) || _('not installed')),
				kv(_('sing-box'), (versions && versions.singbox) || _('not installed')),
				kv(_('geoip-cn.srs'), geoip ? fc.fmtBytes(geoip.size) : _('missing')),
				kv(_('geosite-cn.srs'), geosite ? fc.fmtBytes(geosite.size) : _('missing')),
				kv(_('Core release'), core || '—')
			]));
		}

		function startUpdate(core) {
			if (updatePolling)
				return;
			updatePolling = true;
			updateSection.style.display = '';
			dom.content(updateLog, _('Starting…'));
			fc.run(fc.updateCore, { core: core }, 600000).then(() => {
				fc.notifyOk(_('Core update finished.'));
			}).catch((error) => {
				fc.notifyError(error);
			}).finally(() => {
				updatePolling = false;
				updateSection.style.display = 'none';
				refreshAll();
			});
		}

		function pollUpdateStatus() {
			if (!updatePolling)
				return Promise.resolve();
			return L.resolveDefault(fc.updateStatus(), {}).then((res) => {
				if (res && res.log) {
					updateLog.textContent = res.log;
					updateLog.scrollTop = updateLog.scrollHeight;
				}
				if (res && (res.state === 'done' || res.state === 'failed'))
					updatePolling = false;
			});
		}

		/* -------------------------------------------------------------- health */
		const healthNode = E('div', {});

		function paintHealth(health) {
			if (!health) {
				dom.content(healthNode, E('span', { 'class': 'flclash-empty' }, _('No environment data.')));
				return;
			}
			const rows = [
				[ _('kmod-nft-nat (REDIRECT)'), health.modules && health.modules.nft_nat ],
				[ _('kmod-nft-tproxy (TPROXY)'), health.modules && health.modules.nft_tproxy ],
				[ _('kmod-tun / /dev/net/tun'), health.tun_dev && health.modules && health.modules.tun ],
				[ _('fw4 / nftables'), health.fw4 && health.nft ],
				[ _('IPv6 stack'), !health.ipv6_disabled ],
				[ _('CA certificates'), health.ca ],
				[ _('System clock synced'), health.clock_ok ],
				[ _('dnsmasq present'), health.dnsmasq ],
				[ _('Runtime on tmpfs'), health.tmpfs ],
				[ _('FlClash nft table'), health.nft_table ],
				[ _('DNS listener :1053'), health.dns_listener ]
			];
			dom.content(healthNode, E('div', { 'class': 'flclash-health' }, rows.map((row) =>
				E('div', { 'class': 'flclash-health-row' }, [
					E('span', { 'class': 'flclash-health-label' }, row[0]),
					chip(row[1], _('OK'), _('Unavailable'))
				]))));
		}

		/* ------------------------------------------------------------- runtime */
		const runtimeNode = E('div', {});

		function paintRuntime(status) {
			const mem = (status && status.memory) || {};
			const total = Number(mem.total_kb) || 0;
			const avail = Number(mem.available_kb) || 0;
			const used = Math.max(0, total - avail);
			const pct = total ? Math.min(100, Math.round(used * 100 / total)) : 0;
			/* One stacked bar: core, API, other used, then still-available.
			 * RSS values are part of `used`, so clamp them and leave the
			 * remainder as "other"; a tiny API segment keeps a 2px minimum
			 * so it stays visible on a phone. */
			const core = Math.min(used, Number(mem.core_kb) || 0);
			const api = Math.min(used - core, Number(mem.api_kb) || 0);
			const other = Math.max(0, used - core - api);
			const free = Math.max(0, total - used);
			const seg = (label, cls, kb) => {
				const p = total ? Math.min(100, kb * 100 / total) : 0;
				return E('div', {
					'class': 'flclash-runtime-seg ' + cls,
					'style': (total && p > 0) ? 'width:' + p.toFixed(3) + '%;' : 'display:none',
					'title': _('%s: %s').format(label, fc.fmtBytes(kb * 1024))
				}, '');
			};
			const bar = E('div', {
				'class': 'flclash-runtime-bar',
				'role': 'img',
				'aria-label': total
					? _('Memory: %s used, %s available').format(
						fc.fmtBytes(used * 1024), fc.fmtBytes(free * 1024))
					: _('No memory data')
			}, [
				seg(_('Core RSS'), 'is-core', core),
				seg(_('API RSS'), 'is-api', api),
				seg(_('Other used'), 'is-other', other),
				seg(_('Available'), 'is-free', free)
			]);
			const rss = (label, kb, cls) => E('div', { 'class': 'flclash-runtime-rss-item' }, [
				E('span', { 'class': 'flclash-k' }, [
					E('i', { 'class': 'flclash-dot ' + cls }),
					label
				]),
				E('strong', {}, fc.fmtBytes((Number(kb) || 0) * 1024))
			]);
			dom.content(runtimeNode, E('div', { 'class': 'flclash-runtime' }, [
				E('div', { 'class': 'flclash-runtime-head' }, [
					E('span', { 'class': 'flclash-k' }, _('Memory')),
					E('span', { 'class': 'flclash-runtime-pct' }, total ? pct + '%' : '—')
				]),
				E('strong', { 'class': 'flclash-runtime-value' }, total
					? _('%s / %s').format(fc.fmtBytes(used * 1024), fc.fmtBytes(total * 1024))
					: '—'),
				bar,
				E('div', { 'class': 'flclash-runtime-rss' }, [
					rss(_('Core RSS'), core, 'is-core'),
					rss(_('API RSS'), api, 'is-api'),
					rss(_('Other used'), other, 'is-other'),
					rss(_('Available'), free, 'is-free')
				])
			]));
		}

		/* ---------------------------------------------------------------- logs */
		const logArea = E('textarea', {
			'class': 'cbi-input-textarea flclash-logbox', 'readonly': true, 'wrap': 'soft',
			'spellcheck': 'false'
		}, _('Loading...'));
		const logKeyword = E('input', {
			'class': 'cbi-input-text', 'placeholder': _('Filter keyword, e.g. error'),
			'style': 'min-width:14rem',
			'input': () => refreshLogs()
		});
		const logSource = E('select', { 'class': 'cbi-input-select', 'change': () => refreshLogs() }, [
			E('option', { 'value': 'all' }, _('All')),
			E('option', { 'value': 'core' }, _('Core (mihomo/sing-box)')),
			E('option', { 'value': 'api' }, _('API backend'))
		]);
		let lastLog = '';

		function refreshLogs() {
			return L.resolveDefault(fc.logs({
				/* strings on purpose: the rpcd method declares string args (no
				 * numeric type could satisfy both the view and `ubus call`) */
				lines: String(LOG_LINES),
				keyword: logKeyword.value || '',
				source: logSource.value || 'all'
			}), { lines: [] }).then((res) => {
				if (res && res.error) {
					logArea.value = _('Log read failed: %s').format(res.error);
					return;
				}
				const text = ((res && res.lines) || []).join('\n');
				if (text === lastLog)
					return;
				lastLog = text;
				const stick = logArea.scrollTop + logArea.clientHeight >= logArea.scrollHeight - 8;
				logArea.value = text || _('No matching log lines.');
				if (stick)
					logArea.scrollTop = logArea.scrollHeight;
			}).catch((error) => {
				logArea.value = _('Log read failed: %s').format(error);
			});
		}

		/* ------------------------------------------------------------- layout */

		function refreshAll() {
			return L.resolveDefault(fc.status(), {}).then((status) => {
				paintService(status);
				paintOutbound(status);
				paintRuntime(status);
				/* Keep the snapshot: paintVersions() needs core_version, and the
				 * versions RPC does not return it (previous code passed null,
				 * so "Core release" was stuck on an em dash forever). */
				return status;
			}).then((status) => Promise.all([
				L.resolveDefault(fc.versions(), {}),
				L.resolveDefault(fc.health(), {})
			]).then((res) => {
				paintVersions(res[0], status);
				paintHealth(res[1]);
			})).catch(() => {});
		}

		refreshAll();
		poll.add(refreshAll, 5);
		poll.add(refreshLogs, 4);
		poll.add(pollUpdateStatus, 2);
		refreshLogs();
		runTests();

		function block(title, body) {
			return E('div', { 'class': 'cbi-section' }, [
				E('h3', { 'style': 'margin-top:0' }, title),
				body
			]);
		}

		return E('div', { 'class': 'cbi-map' }, [
			stylesheet(),
			E('h2', {}, _('FlClash — Service Status')),
			E('div', { 'class': 'cbi-map-descr' },
				_('Runtime state of the proxy core, the control API and the transparent takeover.')),

			block(_('Service'), E('div', {}, [
				E('div', { 'class': 'flclash-toolbar' }, [
					svcBadges, E('span', { 'class': 'flclash-fill' }), svcButtons
				]),
				updateSection
			])),

			E('div', { 'class': 'cbi-section' }, [
				E('div', { 'class': 'flclash-toolbar' }, [
					E('h3', { 'style': 'margin:0;flex:1 1 auto' }, _('Connectivity')),
					E('button', {
						'class': 'btn cbi-button cbi-button-action',
						'click': ui.createHandlerFn(controller, runTests)
					}, [ _('Test all') ])
				]),
				connTable
			]),

			block(_('Outbound'), E('div', {}, [ outboundNode ])),
			block(_('Versions & updates'), E('div', {}, [
				E('div', { 'class': 'flclash-toolbar' }, [
					E('span', { 'class': 'flclash-fill' }),
					E('div', { 'class': 'flclash-actions-inner' }, [
						E('button', {
							'class': 'btn cbi-button',
							'click': ui.createHandlerFn(controller, () => startUpdate('mihomo'))
						}, [ _('Update mihomo') ]),
						E('button', {
							'class': 'btn cbi-button',
							'click': ui.createHandlerFn(controller, () => startUpdate('sing-box'))
						}, [ _('Update sing-box') ]),
						E('button', {
							'class': 'btn cbi-button',
							'click': ui.createHandlerFn(controller, () =>
								fc.run(fc.updateGeo, {}, 300000)
									.then(() => fc.notifyOk(_('Geo rule sets updated.')))
									.catch(fc.notifyError))
						}, [ _('Update Geo/.srs') ])
					])
				]),
				versionNode
			])),
			block(_('Environment'), E('div', {}, [
				healthNode,
				E('div', { 'style': 'margin-top:12px' }, [ runtimeNode ])
			])),
			block(_('Logs'), E('div', {}, [
				E('div', { 'class': 'flclash-toolbar' }, [
					logKeyword, logSource, E('span', { 'class': 'flclash-fill' }),
					E('button', {
						'class': 'btn cbi-button',
						'click': ui.createHandlerFn(controller, () =>
							fc.run(fc.cleanLogs).then(refreshLogs))
					}, [ _('Clear logs') ])
				]),
				logArea
			]))
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
