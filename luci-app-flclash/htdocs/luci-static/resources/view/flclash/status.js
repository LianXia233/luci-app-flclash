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
'require flclash as fc';

const LOG_LINES = 160;

function chip(ok, okText, badText) {
	return E('span', { 'class': 'label ' + (ok ? 'success' : 'warning') }, ok ? okText : (badText || okText));
}

return view.extend({
	render: function () {
		const controller = this;

		/* ------------------------------------------------------- service card */
		const svcState = E('span', {}, _('Collecting data...'));
		const svcButtons = E('div', { 'style': 'display:flex;gap:6px;flex-wrap:wrap' });

		function paintService(status) {
			const running = !!(status && status.running);
			const enabled = !!(status && status.enabled);
			dom.content(svcState, [
				chip(running, _('Core running'), _('Core stopped')), ' ',
				chip(enabled, _('Boot enabled'), _('Boot disabled')), ' ',
				chip((status && status.api_running), _('API running'), _('API stopped')), ' ',
				E('span', {}, _('Core %s (%s)').format((status && status.core_type) || 'mihomo',
					(status && status.core_version) || '—')), ' ',
				E('span', {}, _('Takeover: %s').format((status && status.takeover) || 'off')), ' ',
				E('span', {}, _('Uptime: %s').format(fc.fmtDuration(status && status.uptime)))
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
		const connStatus = {};
		const connRows = fc.SITES.map((site) => {
			const state = E('strong', { 'style': 'color:gray' }, '-');
			const latency = E('span', {}, '-');
			connStatus[site.type] = { state, latency };
			return [
				site.name,
				E('a', { 'href': site.url, 'target': '_blank', 'rel': 'noreferrer noopener',
					'style': 'word-break:break-all' }, site.url),
				state,
				latency
			];
		});
		const connTable = E('table', { 'class': 'table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th' }, _('Website')),
				E('th', { 'class': 'th' }, _('URL')),
				E('th', { 'class': 'th' }, _('Connectivity')),
				E('th', { 'class': 'th' }, _('Latency'))
			])
		]);
		/* cbi_update_table (luci-base) wraps every row in tr/td and keeps the
		 * live element references intact, so paintConnectivity() can keep
		 * updating them. */
		cbi_update_table(connTable, connRows);

		function paintConnectivity(results) {
			for (const result of (results || [])) {
				const elements = connStatus[result.site];
				if (!elements)
					continue;
				if (result.result) {
					elements.state.style.setProperty('color', 'green');
					dom.content(elements.state, _('Success'));
					dom.content(elements.latency, _('%d ms').format(result.latency_ms || 0));
				} else {
					elements.state.style.setProperty('color', 'red');
					dom.content(elements.state, result.timed_out ? _('Timed out') : _('Failed'));
					dom.content(elements.latency, '-');
				}
			}
		}

		function runTests() {
			for (const site of fc.SITES) {
				const elements = connStatus[site.type];
				elements.state.style.setProperty('color', 'gray');
				dom.content(elements.state, _('Testing...'));
				dom.content(elements.latency, '-');
			}
			return L.resolveDefault(fc.connectivity({ site: 'all' }), { results: [] })
				.then((res) => paintConnectivity(res.results || []))
				.catch(() => paintConnectivity([]));
		}

		/* ------------------------------------------------------- outbound IP */
		const outboundNode = E('div', {}, _('Collecting data...'));

		function paintOutbound(status) {
			const outbound = status && status.outbound;
			if (!outbound) {
				dom.content(outboundNode, E('span', { 'class': 'cbi-section-descr' },
					_('Outbound information is unavailable while flclash-api is stopped.')));
				return;
			}
			const quality = outbound.quality || {};
			dom.content(outboundNode, E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:14px' }, [
				E('div', {}, [ E('strong', {}, _('IPv4')), E('div', {}, outbound.ip || '—'),
					outbound.country ? E('small', {}, (outbound.country || '') + (outbound.org ? ' · ' + outbound.org : '')) : '' ]),
				E('div', {}, [ E('strong', {}, _('IPv6')), E('div', {}, outbound.ip6 || '—') ]),
				quality && quality.type ? E('div', {}, [
					E('strong', {}, _('Quality')),
					E('div', {}, '%s · %s'.format(quality.type || '—', quality.level || '—'))
				]) : '',
				(outbound.ipinfo && outbound.ipinfo.isp) ? E('div', {}, [
					E('strong', {}, _('ISP')),
					E('div', {}, outbound.ipinfo.isp)
				]) : ''
			]));
		}

		/* ------------------------------------------------- versions & updates */
		const versionNode = E('div', {});
		const updateLog = E('pre', {
			'style': 'background:#101216;color:#d7e2ee;border-radius:8px;padding:10px;font-size:12px;max-height:220px;overflow:auto;white-space:pre-wrap;display:none'
		});
		let updatePolling = false;

		function paintVersions(versions, status) {
			const geoip = (versions && versions.geoip) || null;
			const geosite = (versions && versions.geosite) || null;
			dom.content(versionNode, E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:10px;align-items:center' }, [
				E('span', {}, _('API: %s').format((versions && versions.api) || (status && status.api_version) || '—')),
				E('span', {}, _('mihomo: %s').format((versions && versions.mihomo) || _('not installed'))),
				E('span', {}, _('sing-box: %s').format((versions && versions.singbox) || _('not installed'))),
				E('span', {}, _('geoip-cn.srs: %s').format(geoip ? fc.fmtBytes(geoip.size) : _('missing'))),
				E('span', {}, _('geosite-cn.srs: %s').format(geosite ? fc.fmtBytes(geosite.size) : _('missing')))
			]));
		}

		function startUpdate(core) {
			if (updatePolling)
				return;
			updatePolling = true;
			updateLog.style.display = 'block';
			fc.run(fc.updateCore, { core: core }, 600000).then(() => {
				fc.notifyOk(_('Core update finished.'));
			}).catch((error) => {
				fc.notifyError(error);
			}).finally(() => {
				updatePolling = false;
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
				dom.content(healthNode, _('No environment data.'));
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
			dom.content(healthNode, E('table', { 'class': 'table' }, rows.map((row) => E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td' }, row[0]),
				E('td', { 'class': 'td' }, chip(row[1], _('OK'), _('Unavailable')))
			]))));
		}

		/* ------------------------------------------------------------- runtime */
		const runtimeNode = E('div', {});

		function paintRuntime(status) {
			const mem = (status && status.memory) || {};
			const total = mem.total_kb || 0;
			const avail = mem.available_kb || 0;
			const used = Math.max(0, total - avail);
			const pct = total ? Math.round(used * 100 / total) : 0;
			dom.content(runtimeNode, E('div', { 'style': 'display:flex;flex-wrap:wrap;gap:14px' }, [
				E('div', { 'style': 'min-width:180px' }, [
					E('strong', {}, _('Memory')),
					E('div', {}, _('%s / %s (%d%%)').format(fc.fmtBytes(used * 1024), fc.fmtBytes(total * 1024), pct)),
					E('div', { 'style': 'height:6px;border-radius:3px;background:rgba(0,0,0,.12);margin-top:4px' }, [
						E('div', { 'style': 'width:' + pct + '%;height:100%;background:' + (pct > 85 ? '#d9534f' : '#2f7cf6') })
					])
				]),
				E('div', {}, [ E('strong', {}, _('Core RSS')), E('div', {}, fc.fmtBytes((mem.core_kb || 0) * 1024)) ]),
				E('div', {}, [ E('strong', {}, _('API RSS')), E('div', {}, fc.fmtBytes((mem.api_kb || 0) * 1024)) ])
			]));
		}

		/* ---------------------------------------------------------------- logs */
		const logArea = E('textarea', {
			'class': 'cbi-input-textarea', 'rows': 14, 'readonly': true, 'wrap': 'off',
			'spellcheck': 'false',
			'style': 'width:100%;font-family:monospace;white-space:pre;overflow:auto'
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
				lines: LOG_LINES,
				keyword: logKeyword.value,
				source: logSource.value
			}), { lines: [] }).then((res) => {
				const text = ((res && res.lines) || []).join('\n');
				if (text === lastLog)
					return;
				lastLog = text;
				const stick = logArea.scrollTop + logArea.clientHeight >= logArea.scrollHeight - 8;
				logArea.value = text || _('No matching log lines.');
				if (stick)
					logArea.scrollTop = logArea.scrollHeight;
			});
		}

		/* ------------------------------------------------------------- layout */

		function refreshAll() {
			return L.resolveDefault(fc.status(), {}).then((status) => {
				paintService(status);
				paintOutbound(status);
				paintRuntime(status);
			}).then(() => Promise.all([
				L.resolveDefault(fc.versions(), {}),
				L.resolveDefault(fc.health(), {})
			])).then((res) => {
				paintVersions(res[0], null);
				paintHealth(res[1]);
			}).catch(() => {});
		}

		refreshAll();
		poll.add(refreshAll, 5);
		poll.add(refreshLogs, 4);
		poll.add(pollUpdateStatus, 2);
		refreshLogs();
		runTests();

		return E('div', { 'class': 'cbi-map' }, [
			E('h2', {}, _('FlClash — Service Status')),

			E('div', { 'class': 'cbi-map' }, [
				E('h3', {}, _('Service')),
				E('div', { 'class': 'cbi-section', 'style': 'display:flex;flex-wrap:wrap;gap:10px;align-items:center' },
					[ svcState, svcButtons ]),
				E('div', { 'class': 'cbi-section', 'style': 'margin-top:8px' }, [ updateLog ])
			]),

			E('div', { 'class': 'cbi-map' }, [
				E('h3', { 'style': 'display:flex;align-items:center;gap:8px' }, [
					_('Connectivity'),
					E('button', {
						'class': 'btn cbi-button cbi-button-action',
						'click': ui.createHandlerFn(controller, runTests)
					}, [ _('Test all') ])
				]),
				E('div', { 'class': 'cbi-section' }, [ connTable ])
			]),

			E('div', { 'class': 'cbi-map' }, [
				E('h3', {}, _('Outbound')),
				E('div', { 'class': 'cbi-section' }, [ outboundNode ])
			]),

			E('div', { 'class': 'cbi-map' }, [
				E('h3', {}, _('Versions & updates'), E('div', { 'style': 'display:flex;gap:6px' }, [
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
					}, [ _('Update Geo/.srs') ]),
					E('button', {
						'class': 'btn cbi-button',
						'click': ui.createHandlerFn(controller, () =>
							fc.run(fc.cleanLogs).then(refreshLogs))
					}, [ _('Clear logs') ])
				])),
				E('div', { 'class': 'cbi-section' }, [ versionNode ])
			]),

			E('div', { 'class': 'cbi-map' }, [
				E('h3', {}, _('Environment')),
				E('div', { 'class': 'cbi-section' }, [ healthNode ]),
				E('div', { 'class': 'cbi-section', 'style': 'margin-top:8px' }, [ runtimeNode ])
			]),

			E('div', { 'class': 'cbi-map' }, [
				E('h3', {}, _('Logs')),
				E('div', { 'style': 'display:flex;gap:8px;align-items:center;margin-bottom:6px' }, [
					logKeyword, logSource
				]),
				E('div', { 'class': 'cbi-section' }, [ logArea ])
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
