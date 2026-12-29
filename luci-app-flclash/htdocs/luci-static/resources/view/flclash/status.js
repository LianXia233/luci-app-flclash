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
'require uci';
'require flclash.compat';
'require flclash as fc';

/* The status page is a live view, but a single 5 s tick used to fire status +
 * versions + health + a 240-line log rebuild at once. rpcd handles those ubus
 * calls serially on the router, so opening the page stalled every button for
 * several seconds. Keep the hot path small: status-only on the fast tick,
 * versions/health on a slow tick, bounded incremental logs. */
/* A full Go goroutine dump is thousands of lines; a short window hides the
 * panic header and makes a crash impossible to diagnose from this page. */
const LOG_LINES = 1500;
const VERSION_TICK = 30;   /* versions probe forks both core binaries; rare */
/* Mount every fetched line; the old 300-row cap hid most of the log. Rows are
 * added in small animation-frame batches so a 1500-line refresh never holds
 * the main thread long enough to block buttons, filters or scrolling. */
const LOG_RENDER_MAX = LOG_LINES;
const LOG_RENDER_BATCH = 100;
const LOG_TICK = 8000;
/* syslog lines look like:
 *   Sun Nov 29 12:58:11 2026 daemon.err sing-box[22478]: \x1b[31mERROR\x1b[0m...
 * The core writes ANSI colours to stderr; a <textarea> showed them raw, so
 * strip them before parsing/rendering. */
const LOG_ANSI_RE = /\x1b\[[0-9;]*m/g;
const LOG_SYSLOG_RE = /^(\w{3}\s+\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s+(\S+)\s+([^:]+):\s?(.*)$/;
const LOG_MONTHS = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
const LOG_LEVEL_LABEL = { error: 'ERROR', warning: 'WARN', info: 'INFO', debug: 'DEBUG' };

/* Per-connection dial failures are emitted by sing-box at ERROR through
 * daemon.err: a LAN client retries a CDN edge, a stale DNS answer expires,
 * or a direct target is momentarily unreachable. They are not a service
 * fault. Demote ONLY this narrow pattern to WARN so the status page stops
 * flashing red for routine retries; config errors, panics and API errors
 * keep their original severity. The message still carries sing-box's
 * leading `[uptime] [id duration]` tuple, so the pattern is not anchored. */
const LOG_ROUTINE_DIAL_RE = /connection: open connection to .+ using outbound\/direct\[DIRECT\]: .*?(?:i\/o timeout|connect: connection refused|network is unreachable|connection reset by peer)/i;

function pad2(n) {
	return (n < 10 ? '0' : '') + n;
}

function logLevelFromFacility(facility) {
	switch ((facility || '').split('.').pop()) {
	case 'emerg':
	case 'alert':
	case 'crit':
	case 'err':
	case 'error':
		return 'error';
	case 'warning':
	case 'warn':
		return 'warning';
	case 'debug':
		return 'debug';
	default:
		return 'info';
	}
}

function logLevelFromMessage(message) {
	const m = message.match(/^\s*(?:\[\s*)?(FATAL|ERROR|WARNING|WARN|INFO|DEBUG|TRACE)\b/i);
	if (m) {
		switch (m[1].toUpperCase()) {
		case 'FATAL':
		case 'ERROR':
			return 'error';
		case 'WARNING':
		case 'WARN':
			return 'warning';
		case 'DEBUG':
		case 'TRACE':
			return 'debug';
		default:
			return 'info';
		}
	}
	/* mihomo's logfmt lines carry their own level and reach syslog via stderr,
	 * so the daemon.err facility alone would mark every line as an error. */
	const kv = message.match(/\blevel=(debug|info|warn|warning|error|fatal)\b/i);
	if (kv) {
		switch (kv[1].toLowerCase()) {
		case 'error':
		case 'fatal':
			return 'error';
		case 'warn':
		case 'warning':
			return 'warning';
		case 'debug':
			return 'debug';
		default:
			return 'info';
		}
	}
	return null;
}

function parseLogLine(line) {
	const text = line.replace(LOG_ANSI_RE, '').replace(/\r$/, '');
	const m = text.match(LOG_SYSLOG_RE);
	if (!m)
		return null;
	const stamp = m[1];
	const facility = m[2];
	const tag = m[3].trim();
	const rawMessage = m[4] || '';
	const sourceMatch = tag.match(/^(.+?)(?:\[(\d+)\])?$/);
	const source = sourceMatch ? sourceMatch[1] : tag;
	const pid = sourceMatch && sourceMatch[2] ? sourceMatch[2] : '';
	const innerLevel = logLevelFromMessage(rawMessage);
	const level = innerLevel || (source === 'flclash-api'
		? (/\b(error|failed|panic|fatal)\b/i.test(rawMessage) ? 'error'
			: (/\bwarn(?:ing)?\b/i.test(rawMessage) ? 'warning' : 'info'))
		: logLevelFromFacility(facility));
	const message = rawMessage.replace(/^\s*(?:\[\s*)?(?:FATAL|ERROR|WARNING|WARN|INFO|DEBUG|TRACE)\s*\]?\s*/i, '');
	/* sing-box labels routine dial failures as ERROR; surface them as WARN. */
	const finalLevel = (innerLevel === 'error' || (!innerLevel && level === 'error'))
		&& (source === 'sing-box' || source === 'flclash-core') && LOG_ROUTINE_DIAL_RE.test(message)
		? 'warning' : level;
	const tm = stamp.match(/(\w{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})/);
	const month = tm ? LOG_MONTHS[tm[1]] : 0;
	const key = tm
		? tm[6] + pad2(month + 1) + pad2(Number(tm[2])) +
			tm[3] + tm[4] + tm[5]
		: stamp;
	return {
		stamp: stamp,
		/* The router writes syslog stamps in its local zone (Asia/Shanghai by
		 * default). Render the full Beijing date + time, not just HH:MM:SS. */
		time: tm
			? tm[6] + '-' + pad2(month + 1) + '-' + pad2(Number(tm[2])) +
				' ' + tm[3] + ':' + tm[4] + ':' + tm[5]
			: stamp,
		key: key,
		facility: facility,
		source: source,
		pid: pid,
		level: finalLevel,
		message: message || '—',
		raw: text
	};
}

function parseLogLines(lines) {
	const entries = [];
	let current = null;
	for (const line of lines || []) {
		const clean = line.replace(LOG_ANSI_RE, '').replace(/\r$/, '');
		if (!clean.trim())
			continue;
		const entry = parseLogLine(clean);
		if (entry) {
			entries.push(entry);
			current = entry;
		}
		else if (current) {
			/* Continuations (stack traces, wrapped JSON) have no syslog
			 * prefix; keep them attached to the row they belong to. */
			current.message += '\n' + clean;
			current.raw += '\n' + clean;
		}
	}
	return entries;
}

function logSourceClass(source) {
	if (/flclash-api/i.test(source))
		return 'is-api';
	if (/sing-box|mihomo|flclash-core/i.test(source))
		return 'is-core';
	if (/profile/i.test(source))
		return 'is-api';
	return 'is-app';
}

/* Routine dial failures are demoted to WARN in parseLogLine; they fold
 * below like any other repeated warning. Collapse consecutive repeats (the
 * fake-ip errors and direct dial timeouts
 * repeat every few seconds) into one row with an xN counter. The sing-box
 * leading `[uptime] [id duration]` tuple differs on every line, so exclude it
 * from the comparison key while keeping it in the displayed message. */
function logSignature(entry) {
	const body = entry.message.replace(/^\[\d+\]\s+\[[^\]]+\]\s*/, '');
	return entry.level + '\u0000' + entry.source + '\u0000' + body;
}

function foldEntries(entries) {
	const out = [];
	for (const entry of entries) {
		const signature = logSignature(entry);
		const prev = out[out.length - 1];
		if (prev && prev.signature === signature) {
			prev.count++;
			prev.lastStamp = entry.stamp;
			prev.raw += '\n' + entry.raw;
			continue;
		}
		out.push(Object.assign({}, entry, {
			count: 1,
			lastStamp: entry.stamp,
			signature: signature
		}));
	}
	return out;
}

function stylesheet() {
	return E('link', { 'rel': 'stylesheet', 'href': L.env.flclashCssUrl || L.resource('flclash.css') });
}

function chip(ok, okText, badText, idleText) {
	if (ok)
		return E('span', { 'class': 'label success' }, okText);
	/* `idleText` marks a check that is legitimately absent (proxy switched
	 * off): render it neutral instead of warning the user about a fault. */
	if (idleText)
		return E('span', { 'class': 'label' }, idleText);
	return E('span', { 'class': 'label warning' }, badText || okText);
}

function takeoverLabel(state, mode) {
	if (mode === 'tproxy' && (state === 'on' || state === 'tproxy'))
		return _('TPROXY (TCP + UDP)');
	if (mode === 'redirect' && (state === 'on' || state === 'redirect'))
		return _('Redirect (TCP)');
	if (mode === 'tun' && (state === 'on' || state === 'tun'))
		return _('TUN');
	switch (state) {
	case 'tun':
		return _('TUN');
	case 'tproxy':
		return _('TPROXY (TCP + UDP)');
	case 'redirect':
		return _('Redirect (TCP)');
	case 'on':
		return _('REDIRECT / TPROXY');
	default:
		return _('Off');
	}
}

function kv(label, value, extra, valueTitle) {
	const vProps = { 'class': 'flclash-v' };
	if (valueTitle)
		vProps.title = valueTitle;
	return E('div', {}, [
		E('span', { 'class': 'flclash-k' }, label),
		E('span', vProps, value),
		extra || ''
	]);
}

return view.extend({
	render: function () {
		const controller = this;

		/* ------------------------------------------------------- service card */
		document.body.classList.add('flclash-status-active');
		const svcBadges = E('div', { 'class': 'flclash-badges' }, _('Collecting data...'));
		const svcButtons = E('div', { 'class': 'flclash-actions-inner' });
		const svcDot = E('span', { 'class': 'fls-status-dot' });
		const svcTitle = E('h3', { 'class': 'fls-hero-title' }, _('Collecting data...'));
		const svcUptime = E('span', { 'class': 'fls-hero-uptime' });
		let currentStatus = null, serviceBusy = false, serviceSig = null;

		function runServiceAction(action) {
			if (serviceBusy)
				return Promise.resolve();
			serviceBusy = true;
			paintServiceButtons();
			return fc.run(fc.setService, { action: action })
				.then(() => refreshAll())
				.catch((error) => fc.notifyError(error))
				.finally(() => {
					serviceBusy = false;
					paintServiceButtons();
				});
		}

		function paintServiceButtons() {
			const running = !!(currentStatus && currentStatus.running);
			/* These buttons only depend on `running` (and the busy flag).
			 * The 5 s poll also refreshes the uptime badge; rebuilding the
			 * buttons on every poll replaced the one being clicked. */
			const sig = running + '|' + serviceBusy;
			if (sig === serviceSig)
				return;
			serviceSig = sig;
			const disabled = serviceBusy ? 'disabled' : null;
			dom.content(svcButtons, [
				E('button', {
					'class': 'btn cbi-button ' + (running ? '' : 'cbi-button-positive'),
					'disabled': disabled,
					'click': ui.createHandlerFn(controller, () => runServiceAction(running ? 'stop' : 'start'))
				}, [ serviceBusy ? _('Working…') : (running ? _('Stop core') : _('Start core')) ]),
				E('button', {
					'class': 'btn cbi-button',
					'disabled': disabled,
					'click': ui.createHandlerFn(controller, () => runServiceAction('restart'))
				}, [ _('Restart service') ]),
				...(uci.get('flclash', 'webui', 'enabled') === '0' ? [] : [
					E('button', {
						'class': 'btn cbi-button cbi-button-action',
						'click': ui.createHandlerFn(controller, () => fc.openWebui())
					}, [ _('Open WebUI') ])
				]),
				E('button', {
					'class': 'btn cbi-button',
					'disabled': disabled,
					'click': ui.createHandlerFn(controller, () =>
						fc.run(fc.flushDns).then(() => fc.notifyOk(_('DNS cache flushed.'))).catch(fc.notifyError))
				}, [ _('Flush DNS') ])
			]);
		}

		let svcChipSig = null;
		function paintService(status) {
			currentStatus = status;
			const running = !!(status && status.running);
			const enabled = !!(status && status.enabled);
			const api = !!(status && status.api_running);
			svcDot.className = 'fls-status-dot ' + (running ? 'is-on' : 'is-off');
			dom.content(svcTitle, running ? _('Core running') : _('Core stopped'));
			dom.content(svcUptime, _('Uptime: %s').format(fc.fmtDuration(status && status.uptime)));
			/* Uptime lives outside svcBadges, so badge DOM is only rebuilt
			 * when an actual state changes, never on a plain uptime tick. */
			const chipSig = [ running, enabled, api, status && status.core, status && status.takeover, status && status.proxy_mode ].join('|');
			if (chipSig !== svcChipSig) {
				svcChipSig = chipSig;
				dom.content(svcBadges, [
					chip(enabled, _('Boot enabled'), _('Boot disabled')),
					chip(api, _('API running'), _('API stopped')),
					E('span', { 'class': 'label' }, _('Core: %s').format((status && status.core) || 'sing-box')),
					E('span', { 'class': 'label' }, _('Takeover: %s').format(takeoverLabel(status && status.takeover, status && status.proxy_mode)))
				]);
			}
			paintServiceButtons();
		}

		/* ---------------------------------------------------- connectivity */
		/* Plain divs, not a <table>: themes switch tables to a card layout
		 * below ~600px, which turned every site into four stacked label/value
		 * pairs. With a grid the URL sits under the site name at any width. */
		const connStatus = {};
		/* Only one test run may be in flight. Repeated clicks used to fan out
		 * eleven more ubus calls per click and queue behind the previous run. */
		let testsInFlight = false;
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
				latency,
				state
			]);
		});
		const connTable = E('div', { 'class': 'flclash-conn' }, [
			E('div', { 'class': 'flclash-conn-head' }, [
				E('span', {}, _('Website')),
				E('span', {}, _('RTT')),
				E('span', {}, _('Connection result'))
			])
		].concat(connRows));

		function paintOne(result) {
			const elements = result ? connStatus[result.site] : null;
			if (!elements)
				return;
			/* rtt_ms is the end-to-end TLS/HTTP round trip, not the local
			 * proxy handshake. Show it only for a completed real connection. */
			const ok = !!(result && result.result);
			const rtt = result && (result.rtt_ms != null ? result.rtt_ms : result.latency_ms);
			dom.content(elements.latency, ok && rtt > 0 ? _('%d ms').format(rtt) : '-');
			elements.state.className = 'flclash-conn-state ' + (ok ? 'is-ok' : 'is-fail');
			dom.content(elements.state, ok
				? _('Success')
				: (result && result.timed_out ? _('Timed out') : _('Failed')));
		}

		const testBtn = E('button', {
			'class': 'btn cbi-button cbi-button-action',
			/* Plain handler: ui.createHandlerFn would disable the button and
			 * spin it for the whole request, which is exactly the block this
			 * change removes. runTests() owns its own visual state. */
			'click': (ev) => {
				ev.preventDefault();
				runTests();
			}
		}, [ _('Test all') ]);

		/* One backend call runs all sites in parallel; a dead site no longer
		 * blocks the rest, and the whole test is a single rpcd request instead
		 * of eleven requests competing with the 1500-line log fetch. */
		function runTests() {
			if (testsInFlight)
				return Promise.resolve();
			testsInFlight = true;
			/* Keep the button clickable while the automatic run is in flight:
			 * disabling it made a manual click wait for the whole 11-site
			 * probe (up to the 8 s curl timeout) before it could even fire.
			 * A click during the run is a no-op, since that run is already
			 * testing exactly the same sites. */
			testBtn.setAttribute('aria-busy', 'true');
			dom.content(testBtn, _('Testing...'));
			for (const site of fc.SITES) {
				const elements = connStatus[site.type];
				elements.state.className = 'flclash-conn-state is-testing';
				dom.content(elements.state, _('Testing...'));
				dom.content(elements.latency, '-');
			}
			const failAll = () => fc.SITES.forEach((site) =>
				paintOne({ site: site.type, result: false }));
			let safetyTimer = null;
			const timeoutPromise = new Promise((resolve) => {
				safetyTimer = window.setTimeout(() => resolve({ results: null }), 15000);
			});
			return Promise.race([
				L.resolveDefault(fc.connectivity({ site: 'all' }), { results: [] }),
				timeoutPromise
			])
				.then((res) => {
					if (res && res.results)
						res.results.forEach(paintOne);
					else
						failAll();
				})
				.catch(failAll)
				.finally(() => {
					if (safetyTimer)
						window.clearTimeout(safetyTimer);
					testsInFlight = false;
					testBtn.removeAttribute('aria-busy');
					dom.content(testBtn, _('Test all'));
					for (const site of fc.SITES) {
						const st = connStatus[site.type].state;
						st.classList.remove('is-testing');
					}
				});
		}

		/* ------------------------------------------------------- outbound IP */
		const outboundNode = E('div', {}, _('Collecting data...'));
		const outboundRefreshBtn = E('button', {
			'class': 'btn cbi-button btn-sm fls-head-btn',
			'type': 'button',
			'click': ui.createHandlerFn(controller, () => {
				outboundRefreshBtn.disabled = true;
				dom.content(outboundRefreshBtn, _('Refreshing…'));
				return fc.run(fc.refreshIpinfo, {}, 30000)
					.then(() => refreshStatus())
					.catch((error) => {
						fc.notifyError(error);
						return refreshStatus();
					})
					.finally(() => {
						if (outboundRefreshBtn.isConnected) {
							outboundRefreshBtn.disabled = false;
							dom.content(outboundRefreshBtn, _('Refresh IP info'));
						}
					});
			})
		}, _('Refresh IP info'));
		const outboundSampled = E('small', { 'class': 'fls-sampled' });
		const outboundHeadTools = E('div', { 'class': 'fls-head-tools' }, [ outboundSampled, outboundRefreshBtn ]);
		/* Status polling repaints this card every tick. Keep the trace panel's
		 * open state outside the DOM so a refresh never folds it back up. */
		let traceExpanded = false;
		let outboundSig = null;

		function paintOutbound(status) {
			const outbound = status && status.outbound;
			const sig = JSON.stringify([ outbound || null, !!(status && status.ipRefreshing) ]);
			if (sig === outboundSig)
				return;
			outboundSig = sig;
			if (!outbound) {
				dom.content(outboundNode, E('span', { 'class': 'flclash-empty' },
					_('Outbound information is unavailable while flclash-api is stopped.')));
				return;
			}
			const quality = outbound.quality || {};
			const info = outbound.ipinfo || {};
			const ispText = String(info.isp || outbound.org || '—');
			dom.content(outboundSampled, outbound.sampledAt
				? _('Updated %s').format(new Date(outbound.sampledAt * 1000).toLocaleTimeString([], { hour12: false }))
				: '');
			const trace = info.cfTrace || [];

			/* Show every raw trace field together with a concrete reading of
			 * its value, not merely a generic description of the field. */
			const traceLabels = {
				ip: _('Exit IP'), loc: _('Region code'), colo: _('Edge node'),
				http: _('HTTP version'), fl: _('Request flags'), h: _('Target host'),
				ts: _('Probe time'), visit_scheme: _('Access protocol'),
				uag: _('Client identifier'), useragent: _('Client identifier'),
				sliver: _('Server group'), sloc: _('Edge location'),
				tls: _('TLS version'), sni: _('SNI status'), warp: _('WARP status'),
				gateway: _('Gateway mode'), rbi: _('Region restriction'), kex: _('Key exchange')
			};
			const regionNames = {
				CN: _('China'), HK: _('Hong Kong, China'), TW: _('Taiwan, China'), MO: _('Macao, China'),
				US: _('United States'), JP: _('Japan'), SG: _('Singapore'), KR: _('South Korea'),
				GB: _('United Kingdom'), DE: _('Germany'), FR: _('France'), CA: _('Canada'), AU: _('Australia')
			};
			const airportNames = {
				LAX: _('Los Angeles'), SFO: _('San Francisco'), HKG: _('Hong Kong, China'),
				NRT: _('Tokyo'), SIN: _('Singapore'), ICN: _('Seoul'),
				FRA: _('Frankfurt'), LHR: _('London'), CDG: _('Paris')
			};
			const cc = String(outbound.country || info.country_code || '').toUpperCase();
			const regionText = cc ? (regionNames[cc] || cc) : '';
			function interpretTrace(key, value) {
				const v = String(value == null ? '' : value);
				switch (key) {
				case 'ip':
					return v.indexOf(':') >= 0
						? _('IPv6 exit address seen by Cloudflare')
						: _('IPv4 exit address seen by Cloudflare');
				case 'loc':
					return _('Exit IP region: %s').format(regionNames[v] || v || '—');
				case 'colo':
					return v ? _('Cloudflare edge node %s (%s)').format(v, airportNames[v] || _('Airport code')) : '';
				case 'http':
					return v === 'http/2' ? _('HTTP/2: multiplexed, preferred by default')
						: (v === 'http/1.1' ? _('HTTP/1.1: one connection per request') : _('HTTP protocol: %s').format(v));
				case 'h':
					return _('Target hostname of the probe request');
				case 'fl':
					return _('Cloudflare internal request flag (hex) for troubleshooting');
				case 'ts': {
					const n = Number(v);
					return isFinite(n) && n > 0
						? _('Unix timestamp (seconds), local time %s').format(new Date(n * 1000).toLocaleString())
						: '';
				}
				case 'visit_scheme':
					return v === 'https' ? _('Client connects to Cloudflare over HTTPS')
						: _('Access protocol: %s').format(v);
				case 'uag':
				case 'useragent':
					if (v.indexOf('curl/') === 0)
						return _('Command-line curl probe; exit IP follows the proxy takeover path');
					if (/Chrome\//.test(v))
						return _('Probe initiated by a Chrome browser client');
					if (/Firefox\//.test(v))
						return _('Probe initiated by a Firefox browser client');
					return _('Client User-Agent identifier');
				case 'sliver':
					return _('Edge node server group identifier: %s').format(v);
				case 'sloc':
					return _('City of the edge node');
				case 'tls':
					return v.indexOf('1.3') >= 0
						? _('TLS 1.3: current mainstream secure version, 1-RTT handshake')
						: _('TLS protocol version: %s').format(v);
				case 'sni':
					return v === 'plaintext'
						? _('SNI sent in plaintext (ESNI/ECH not enabled)')
						: _('SNI status: %s').format(v);
				case 'warp':
					return v === 'off' ? _('Cloudflare WARP not enabled: exit is a regular direct or proxy address')
						: _('WARP status: %s').format(v);
				case 'gateway':
					return v === 'off' ? _('Cloudflare Gateway not used')
						: _('Gateway status: %s').format(v);
				case 'rbi':
					return v === 'off' ? _('Regional blocking inspection (RBI) not enabled')
						: _('Regional blocking inspection: %s').format(v);
				case 'kex':
					return v.indexOf('MLKEM') >= 0
						? _('Post-quantum hybrid key exchange: X25519 + MLKEM')
						: _('TLS key exchange algorithm: %s').format(v);
				default:
					return _('Raw Cloudflare trace field');
				}
			}
			const traceRows = trace.map((item) => {
				const meaning = interpretTrace(item.key, item.value);
				return kv(traceLabels[item.key] || item.key, item.value,
					meaning ? E('div', { 'style': 'font-size:.85em;opacity:.7;word-break:break-word' }, meaning) : '');
			});
			const previousPanel = outboundNode.querySelector('details[data-flclash-trace]');
			if (previousPanel)
				traceExpanded = previousPanel.open;
			/* `open` is a boolean attribute: setting it to false still leaves
			 * the attribute present and the panel expanded. Set it explicitly
			 * only when expanded, and never mirror the transient `toggle`
			 * event fired while the freshly built node is inserted. */
			const traceDetails = E('details', {
				'data-flclash-trace': '1', 'style': 'margin-top:8px'
			}, [
				E('summary', {}, _('Cloudflare trace details')),
				E('div', { 'style': 'opacity:.7;font-size:.9em;margin-top:6px' },
					_('Each row shows: field / raw Cloudflare value / meaning.')),
				E('div', { 'class': 'flclash-kv', 'style': 'margin-top:6px' }, traceRows.length
					? traceRows
					: [ E('div', {}, _('No trace data yet.')) ]),
				E('div', { 'style': 'margin-top:6px;opacity:.7;font-size:.9em' }, [
					_('Data source: '),
					E('a', {
						'href': 'https://www.cloudflare.com/cdn-cgi/trace',
						'target': '_blank', 'rel': 'noreferrer noopener'
					}, 'https://www.cloudflare.com/cdn-cgi/trace')
				])
			]);
			if (traceExpanded)
				traceDetails.setAttribute('open', '');
			else
				traceDetails.removeAttribute('open');

			dom.content(outboundNode, E('div', {}, [
				E('div', { 'class': 'flclash-kv fls-kv-compact' }, [
					kv(_('IPv4'), outbound.ip || '—',
						regionText ? E('small', { 'class': 'fls-subval' }, regionText) : ''),
					kv(_('IPv6'), outbound.ip6 || '—'),
					kv(_('Quality'), (quality.type || quality.level)
						? '%s · %s'.format(quality.type || '—', quality.level || '—') : '—'),
					kv(_('ISP'), ispText, '', ispText === '—' ? '' : ispText),
					kv(_('CF colo'), info.colo || '—')
				]),
				traceDetails
			]));
		}

		/* ------------------------------------------------- versions & updates */
		const versionNode = E('div', {});
		let versionSig = null;

		function paintVersions(versions, status) {
			if (!versions) {
				dom.content(versionNode, E('span', { 'class': 'flclash-empty' }, _('Collecting data...')));
				return;
			}
			const sig = JSON.stringify([ versions, status && status.core_version ]);
			if (sig === versionSig)
				return;
			versionSig = sig;
			const fmtFile = (f) => {
				if (!f)
					return _('Not installed');
				return '%s · %s'.format(fc.fmtBytes(f.size), f.mtime ? fc.fmtDate(f.mtime) : '—');
			};
			const coreName = versions.core || 'sing-box';
			const rawVer = String((status && status.core_version) || versions.singbox || '—');
			const verText = (rawVer === '—' || rawVer.indexOf(coreName) === 0) ? rawVer : (coreName + ' ' + rawVer);
			dom.content(versionNode, E('div', { 'class': 'flclash-kv' }, [
				kv(_('Core'), verText,
					versions.version_ok === false
						? E('span', { 'class': 'label warning', 'style': 'margin-left:6px' },
							_('Need >= %s').format(versions.min_singbox || '1.15.0-alpha13'))
						: ''),
				kv(_('API'), versions.api || '—'),
				kv('geoip-cn.srs', fmtFile(versions.geoip)),
				kv('geosite-cn.srs', fmtFile(versions.geosite))
			]));
		}
		/* -------------------------------------------------------------- health */
		const healthNode = E('div', {});

		function paintHealth(health) {
			if (!health) {
				dom.content(healthNode, E('span', { 'class': 'flclash-empty' }, _('No environment data.')));
				return;
			}
			const takeoverExpected = health.takeover_expected != null
				? !!health.takeover_expected
				: !!(health.proxy_mode && health.proxy_mode !== 'off');
			/* With the proxy off, the nft table and the :1053 listener are
			 * absent by design — not a fault. */
			const idle = takeoverExpected ? null : _('Off');
			const rows = [
				[ _('nft-nat module (REDIRECT)'), health.modules && health.modules.nft_nat ],
				[ _('nft-tproxy module (TPROXY)'), health.modules && health.modules.nft_tproxy ],
				[ _('TUN device'), health.tun_dev && health.modules && health.modules.tun ],
				[ _('fw4 firewall'), health.fw4 && health.nft ],
				[ _('IPv6 stack'), !health.ipv6_disabled ],
				[ _('CA certificates'), health.ca ],
				[ _('System clock synced'), health.clock_ok ],
				[ _('dnsmasq service'), health.dnsmasq ],
				[ _('Runtime on tmpfs'), health.tmpfs ],
				[ _('FlClash nft table'), health.nft_table, _('Unavailable'), idle ],
				[ _('DNS listener :1053'), health.dns_listener, _('Unavailable'), idle ]
			];
			dom.content(healthNode, E('div', { 'class': 'flclash-health' }, rows.map((row) =>
				E('div', { 'class': 'flclash-health-row' }, [
					E('span', { 'class': 'flclash-health-label' }, row[0]),
					chip(row[1], _('Pass'), row[2] || _('Unavailable'), row[3])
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
		const logView = E('div', {
			'class': 'flclash-logview', 'role': 'log', 'tabindex': '0',
			'aria-label': _('Service log')
		}, E('div', { 'class': 'flclash-log-empty' }, _('Loading...')));
		const logStats = E('span', { 'class': 'flclash-log-stats', 'aria-live': 'polite' });
		const logLive = E('span', { 'class': 'flclash-log-live is-live' });
		const logKeyword = E('input', {
			'class': 'cbi-input-text flclash-log-search',
			'placeholder': _('Filter keyword, e.g. error'),
			'input': () => {
				if (keywordTimer)
					clearTimeout(keywordTimer);
				keywordTimer = setTimeout(() => renderLogs(), 180);
			}
		});
		const logSource = E('select', { 'class': 'cbi-input-select flclash-log-source-select', 'change': () => {
			/* A different source is a different tail: do not carry the old
			 * "clear view" cutoff into it. */
			clearCutoff = null;
			viewCleared = false;
			lastRaw = null;
			lastBytes = -1;
			lastRenderSig = null;
			refreshLogs(true);
		} }, [
			E('option', { 'value': 'all' }, _('All')),
			E('option', { 'value': 'core' }, _('Core (sing-box)')),
			E('option', { 'value': 'api' }, _('API backend')),
			E('option', { 'value': 'profile' }, _('Subscription updates'))
		]);
		const logLevel = E('select', { 'class': 'cbi-input-select flclash-log-level-select', 'change': () => renderLogs() }, [
			E('option', { 'value': 'all' }, _('All levels')),
			E('option', { 'value': 'error' }, _('Error')),
			E('option', { 'value': 'warning' }, _('Warning')),
			E('option', { 'value': 'info' }, _('Info')),
			E('option', { 'value': 'debug' }, _('Debug'))
		]);
		const logPauseBtn = E('button', {
			'class': 'btn cbi-button flclash-log-btn',
			'click': ui.createHandlerFn(controller, () => {
				logPaused = !logPaused;
				paintPause();
				if (!logPaused)
					refreshLogs(true);
			})
		});
		const logScrollBtn = E('button', {
			'class': 'btn cbi-button flclash-log-btn',
			'click': ui.createHandlerFn(controller, () => {
				autoScroll = !autoScroll;
				paintScrollBtn();
				if (autoScroll)
					scrollToTop();
			})
		});
		const logCopyBtn = E('button', {
			'class': 'btn cbi-button flclash-log-btn',
			'click': ui.createHandlerFn(controller, copyLogs)
		}, [ _('Copy') ]);
		const logClearBtn = E('button', {
			'class': 'btn cbi-button flclash-log-btn',
			'click': ui.createHandlerFn(controller, () => {
				return L.resolveDefault(fc.cleanLogs(), {}).then((res) => {
					if (res && res.error) {
						fc.notifyError(res.error);
						return;
					}
					rawEntries = [];
					lastRaw = null;
					lastBytes = -1;
					lastRenderSig = null;
					clearCutoff = null;
					viewCleared = false;
					renderLogs();
					fc.notifyOk(_('Logs cleared.'));
				}).catch(fc.notifyError);
			})
		}, [ _('Clear logs') ]);

		const logColumns = E('div', { 'class': 'flclash-log-columns' }, [
			E('span', {}, _('Time')),
			E('span', {}, _('Level')),
			E('span', {}, _('Source')),
			E('span', {}, _('Message'))
		]);

		const logMeta = E('div', { 'class': 'flclash-log-meta' }, [logLive, logStats]);
		const logTools = E('div', { 'class': 'flclash-log-tools' }, [
			E('div', { 'class': 'flclash-log-filter' }, [
				logKeyword, logSource, logLevel
			]),
			E('div', { 'class': 'flclash-log-actions' }, [
				logPauseBtn, logScrollBtn, logCopyBtn, logClearBtn
			])
		]);

		let rawEntries = [];
		/* Sentinel values, not empty strings: a genuinely empty ring must still
		 * replace the initial "Loading…" placeholder on the first load. */
		let lastRaw = null;
		let lastBytes = -1;
		let logPaused = false;
		let autoScroll = true;
		let clearCutoff = null;
		let viewCleared = false;
		let keywordTimer = null;
		let logTimer = null;
		let scrollGuard = false;
		/* A repeated refresh usually leaves every row unchanged. Rebuilding
		 * identical DOM nodes costs more than the fetch; remember the rendered
		 * slice and skip it. */
		let lastRenderSig = null;
		/* Progressive mounting state. A 1500-row rebuild is split across
		 * animation frames; a newer render bumps the token and cancels the
		 * pending frame so stale chunks can never leak into the new list. */
		let renderRaf = null;
		let renderToken = 0;

		function cancelLogRender() {
			renderToken++;
			if (renderRaf != null && typeof cancelAnimationFrame === 'function')
				cancelAnimationFrame(renderRaf);
			renderRaf = null;
		}

		function baseEntries() {
			return clearCutoff == null
				? rawEntries
				: rawEntries.filter((entry) => entry.key > clearCutoff);
		}

		function filteredEntries() {
			const keyword = (logKeyword.value || '').trim().toLowerCase();
			const level = logLevel.value || 'all';
			return foldEntries(baseEntries()).filter((entry) => {
				if (level !== 'all' && entry.level !== level)
					return false;
				if (keyword && entry.raw.toLowerCase().indexOf(keyword) < 0)
					return false;
				return true;
			});
		}

		function paintLogStats(visible, baseLength, renderedLength) {
			let occurrences = 0, errors = 0, warnings = 0;
			for (const entry of visible) {
				const count = entry.count || 1;
				occurrences += count;
				if (entry.level === 'error')
					errors += count;
				else if (entry.level === 'warning')
					warnings += count;
			}
			const nodes = [
				E('span', {}, occurrences === baseLength
					? _('%d lines').format(baseLength)
					: _('%d of %d lines').format(occurrences, baseLength))
			];
			if (errors)
				nodes.push(E('span', { 'class': 'flclash-log-stat is-error' },
					_('%d errors').format(errors)));
			if (warnings)
				nodes.push(E('span', { 'class': 'flclash-log-stat is-warning' },
					_('%d warnings').format(warnings)));
			if (renderedLength != null && renderedLength < visible.length)
				nodes.push(E('span', { 'class': 'flclash-log-stat' },
					_('Rendering latest %d lines').format(renderedLength)));
			dom.content(logStats, nodes);
		}

		function paintPause() {
			dom.content(logPauseBtn, logPaused ? _('Resume') : _('Pause'));
			logPauseBtn.setAttribute('aria-pressed', logPaused ? 'true' : 'false');
			logPauseBtn.classList.toggle('is-on', logPaused);
			dom.content(logLive, [
				E('i', { 'class': 'flclash-log-dot' }),
				logPaused ? _('Paused') : _('Live')
			]);
			logLive.className = 'flclash-log-live ' + (logPaused ? 'is-paused' : 'is-live');
		}

		function paintScrollBtn() {
			dom.content(logScrollBtn, autoScroll
				? _('Auto-scroll: on') : _('Auto-scroll: off'));
			logScrollBtn.setAttribute('aria-pressed', autoScroll ? 'true' : 'false');
			logScrollBtn.classList.toggle('is-on', autoScroll);
		}

		function scrollToTop() {
			if (!logView.scrollHeight)
				return;
			scrollGuard = true;
			logView.scrollTop = 0;
			setTimeout(() => { scrollGuard = false; }, 80);
		}

		logView.addEventListener('scroll', () => {
			if (scrollGuard)
				return;
			/* Newest rows are at the top, so "following live" means staying
			 * at scrollTop 0 instead of pinning to the bottom. */
			const atTop = logView.scrollTop <= 8;
			if (!atTop && autoScroll) {
				autoScroll = false;
				paintScrollBtn();
			}
		});

		function logRow(entry) {
			const count = entry.count || 1;
			const title = count > 1 ? entry.stamp + ' – ' + entry.lastStamp : entry.stamp;
			return E('div', {
				'class': 'flclash-log-row is-' + entry.level,
				'title': title
			}, [
				E('time', { 'class': 'flclash-log-time' }, entry.time),
				E('span', { 'class': 'flclash-log-level-cell' }, [
					E('span', { 'class': 'flclash-log-level is-' + entry.level },
						LOG_LEVEL_LABEL[entry.level] || entry.level.toUpperCase()),
					count > 1
						? E('span', {
							'class': 'flclash-log-repeat',
							'title': _('%d repeated lines').format(count)
						}, '×' + count)
						: ''
				]),
				E('span', {
					'class': 'flclash-log-source ' + logSourceClass(entry.source),
					'title': entry.pid ? entry.source + '[' + entry.pid + ']' : entry.source
				}, entry.source),
				E('span', { 'class': 'flclash-log-msg' }, entry.message)
			]);
		}

		function renderLogs() {
			const base = baseEntries();
			const visible = filteredEntries();
			const rendered = visible.length > LOG_RENDER_MAX
				? visible.slice(visible.length - LOG_RENDER_MAX) : visible;
			paintLogStats(visible, base.length, rendered.length);
			/* Keep foldEntries on chronological order, then show newest first
			 * so a newly arrived line is visible without scrolling. */
			rendered.reverse();
			logCopyBtn.disabled = visible.length === 0;

			if (!visible.length) {
				cancelLogRender();
				let text;
				if (viewCleared)
					text = _('View cleared. Waiting for new log lines…');
				else if (base.length)
					text = _('No matching log lines.');
				else
					text = _('No log lines.');
				const emptySig = 'empty:' + text;
				if (emptySig === lastRenderSig)
					return;
				lastRenderSig = emptySig;
				dom.content(logView, E('div', { 'class': 'flclash-log-empty' }, text));
				return;
			}

			const renderSig = rendered.map((entry) =>
				entry.key + '\u0000' + (entry.count || 1) + '\u0000' +
				entry.lastStamp + '\u0000' + entry.level + '\u0000' + entry.message
			).join('\u0001');
			if (renderSig === lastRenderSig)
				return;
			lastRenderSig = renderSig;

			cancelLogRender();
			const token = renderToken;
			const keepScroll = autoScroll ? null : logView.scrollTop;
			logView.textContent = '';
			let index = 0;
			const paintChunk = () => {
				if (token !== renderToken)
					return;
				const frag = document.createDocumentFragment();
				const end = Math.min(index + LOG_RENDER_BATCH, rendered.length);
				for (; index < end; index++)
					frag.appendChild(logRow(rendered[index]));
				logView.appendChild(frag);
				/* Newest is already the first row; keep the top in view while
				 * older chunks are appended below it. */
				if (autoScroll)
					logView.scrollTop = 0;
				else if (keepScroll != null)
					logView.scrollTop = keepScroll;
				if (index < rendered.length) {
					renderRaf = requestAnimationFrame(paintChunk);
					return;
				}
				renderRaf = null;
				if (autoScroll)
					scrollToTop();
			};
			paintChunk();
		}

		let logInFlight = false;
		function refreshLogs(force, limit) {
			if ((testsInFlight && !force) || (logPaused && !force) || logInFlight)
				return Promise.resolve();
			logInFlight = true;
			const want = limit || LOG_LINES;
			return L.resolveDefault(fc.logs({
				/* strings on purpose: the rpcd method declares string args (no
				 * numeric type could satisfy both the view and `ubus call`) */
				lines: String(want),
				/* Filtering happens in the view: no RPC on every keystroke, and
				 * the line/filter counts stay consistent. */
				keyword: '',
				source: logSource.value || 'all'
			}), { lines: [] }).then((res) => {
				if (res && res.error) {
					lastRaw = null;
					lastBytes = -1;
					lastRenderSig = null;
					cancelLogRender();
					dom.content(logView, E('div', { 'class': 'flclash-log-empty is-error' },
						_('Log read failed: %s').format(res.error)));
					logInFlight = false;
					return;
				}
				const lines = (res && res.lines) || [];
				const raw = lines.join('\n');
				const bytes = (res && res.cache_bytes) ? res.cache_bytes : 0;
				if (raw === lastRaw && bytes === lastBytes) {
					logInFlight = false;
					return;
				}
				lastRaw = raw;
				lastBytes = bytes;
				rawEntries = parseLogLines(lines);
				if (viewCleared && clearCutoff == null && rawEntries.length)
					clearCutoff = rawEntries[rawEntries.length - 1].key;
				renderLogs();
			}).catch((error) => {
				lastRaw = null;
				lastBytes = -1;
				lastRenderSig = null;
				cancelLogRender();
				dom.content(logView, E('div', { 'class': 'flclash-log-empty is-error' },
					_('Log read failed: %s').format(error)));
			}).finally(() => { logInFlight = false; });
		}

		function copyFallback(text) {
			return new Promise((resolve, reject) => {
				const area = E('textarea', {
					'style': 'position:fixed;left:-9999px;top:0;opacity:0'
				});
				area.value = text;
				document.body.appendChild(area);
				area.focus();
				area.select();
				try {
					if (!document.execCommand('copy'))
						throw new Error('execCommand returned false');
					resolve();
				}
				catch (error) {
					reject(error);
				}
				finally {
					area.parentNode.removeChild(area);
				}
			});
		}

		function copyText(text) {
			if (navigator.clipboard && window.isSecureContext)
				return navigator.clipboard.writeText(text).catch(() => copyFallback(text));
			return copyFallback(text);
		}

		function copyLogs() {
			const visible = filteredEntries();
			if (!visible.length) {
				fc.notifyOk(_('No log lines to copy.'));
				return;
			}
			copyText(visible.map((entry) => entry.raw).join('\n'))
				.then(() => fc.notifyOk(_('Log copied.')))
				.catch(fc.notifyError);
		}

		paintPause();
		paintScrollBtn();

		/* ------------------------------------------------------------- layout */

		/* --- staged, non-blocking refresh -----------------------------------
		 * The old refreshAll fired status + versions + health on EVERY 5 s tick.
		 * rpcd serialises those ubus calls, and versions forks both core
		 * binaries (~600 ms), so a poll storm starved the action buttons.
		 * Split into a light status tick and a slow versions tick, each with an
		 * in-flight guard so a slow RPC can never stack a second one on top. */
		let statusInFlight = false, slowInFlight = false;
		let lastStatus = null, lastVersions = null;

		function refreshStatus() {
			/* Do not block status/versions/health on connectivity tests: the
			 * 11-site probe occupies one rpcd slot for several seconds and used
			 * to leave cards stuck on "Collecting data..." on first open. */
			if (statusInFlight)
				return Promise.resolve();
			statusInFlight = true;
			return L.resolveDefault(fc.status(), {}).then((status) => {
				lastStatus = status;
				paintService(status);
				paintOutbound(status);
				paintRuntime(status);
				if (lastVersions)
					paintVersions(lastVersions, lastStatus);
			}).catch(() => {}).finally(() => { statusInFlight = false; });
		}

		function refreshSlow() {
			if (slowInFlight)
				return Promise.resolve();
			slowInFlight = true;
			return Promise.all([
				L.resolveDefault(fc.versions(), {}),
				L.resolveDefault(fc.health(), {})
			]).then((res) => {
				/* paintVersions needs core_version from the status snapshot;
				 * the versions RPC itself does not return it. */
				lastVersions = res[0];
				paintVersions(lastVersions, lastStatus);
				paintHealth(res[1]);
			}).catch(() => {}).finally(() => { slowInFlight = false; });
		}

		function refreshAll() {
			/* Buttons call this after an action: refresh both tiers at once. */
			return refreshStatus().then(() => refreshSlow());
		}

		/* Paint the cheap status immediately; defer the slow core-binary probe
		 * to an idle callback so first paint never waits on rpcd. */
		refreshStatus();
		if (typeof requestIdleCallback === 'function')
			requestIdleCallback(() => refreshSlow(), { timeout: 3000 });
		else
			setTimeout(() => refreshSlow(), 800);

		poll.add(refreshStatus, 5);
		poll.add(refreshSlow, VERSION_TICK);
		/* Dedicated log timer: bounded lines, in-flight guard, and paused while
		 * the tab is hidden so a background tab never hammers rpcd. */
		logTimer = setInterval(() => {
			if (!document.hidden && !testsInFlight)
				refreshLogs();
		}, LOG_TICK);
		/* Fetch the full 1500-line tail immediately. The RPC takes ~0.1 s on
		 * this router, so waiting for an idle window only made the panel look
		 * slower; mounting is what used to block, and that is now batched. */
		setTimeout(() => {
			if (!document.hidden)
				refreshLogs();
		}, 0);
		/* The test is now one parallel curl call, but it still occupies rpcd
		 * until the slowest site finishes (up to the 8 s timeout). Defer the
		 * automatic run to idle so the first status/log paint and the buttons
		 * are interactive first. While it runs, other polling is paused and
		 * the button stays clickable. */
		if (typeof requestIdleCallback === 'function')
			requestIdleCallback(() => { if (!document.hidden) runTests(); }, { timeout: 5000 });
		else
			setTimeout(() => { if (!document.hidden) runTests(); }, 2500);

		function block(title, body, extraClass, headerExtra) {
			return E('div', { 'class': 'cbi-section fls-card ' + (extraClass || '') }, [
				E('div', { 'class': 'fls-card-head' }, [
					E('h3', { 'class': 'fls-card-title' }, title),
					headerExtra || ''
				]),
				body
			]);
		}

		/* LuCI keeps view instances alive after navigation. Wire cleanup to
		 * the hash change (and let a host-provided cleanup hook call it too)
		 * so the dedicated log timer, the keyword debounce and both poll
		 * entries never outlive this page. */
		const onLeave = () => controller.cleanup();
		controller.cleanup = function () {
			window.removeEventListener('hashchange', onLeave);
			document.body.classList.remove('flclash-status-active');
			if (logTimer)
				clearInterval(logTimer);
			logTimer = null;
			if (keywordTimer)
				clearTimeout(keywordTimer);
			keywordTimer = null;
			cancelLogRender();
			/* Older luci-base releases have no poll.remove(): calling it
			 * unconditionally threw a TypeError and skipped the task
			 * cleanup below. */
			if (typeof poll.remove === 'function') {
				poll.remove(refreshStatus);
				poll.remove(refreshSlow);
			}
			/* Stop any task polling started from this page. */
			fc.cancelAllTasks();
		};
		window.addEventListener('hashchange', onLeave);

		const geoUpdateBtn = E('button', {
			'class': 'btn cbi-button btn-sm',
			'click': ui.createHandlerFn(controller, () =>
				fc.run(fc.updateGeo, {}, 300000)
					.then(() => fc.notifyOk(_('Geo rule sets updated.')))
					.catch(fc.notifyError))
		}, [ _('Update Geo/.srs') ]);

		return E('div', { 'class': 'flclash-status' }, [
			stylesheet(),
			E('h2', {}, _('FlClash — Service Status')),
			E('div', { 'class': 'cbi-map-descr' },
				_('Runtime state of the proxy core, the control API and the transparent takeover.')),

			E('div', { 'class': 'cbi-section fls-card fls-hero' }, [
				E('div', { 'class': 'fls-hero-head' }, [
					E('div', { 'class': 'fls-hero-title-wrap' }, [ svcDot, svcTitle ]),
					svcUptime
				]),
				svcBadges,
				E('div', { 'class': 'fls-hero-actions' }, [ svcButtons ])
			]),

			E('div', { 'class': 'fls-grid-top' }, [
				block(_('Network connectivity'), connTable, 'fls-conn-card', testBtn),
				E('div', { 'class': 'fls-side-col' }, [
					block(_('Outbound'), E('div', { 'class': 'fls-outbound' }, [ outboundNode ]), 'fls-outbound-card', outboundHeadTools),
					block(_('Versions & updates'), E('div', {}, [ versionNode ]), 'fls-version-card', geoUpdateBtn)
				])
			]),

			block(_('Environment health'), E('div', { 'class': 'fls-env-grid' }, [
				healthNode,
				E('div', { 'class': 'fls-mem-box' }, [ runtimeNode ])
			]), 'fls-env-card'),
			block(_('Logs'), E('div', { 'class': 'flclash-log-panel' }, [
				logMeta,
				logTools,
				logColumns,
				logView
			]), 'fls-log-card')
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
