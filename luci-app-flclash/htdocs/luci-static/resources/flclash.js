/*
 * FlClash for OpenWrt — shared LuCI module.
 *
 * Every call goes through the rpcd object `flclash` (luci.flclash), which is
 * ACL-gated and validates every argument before it reaches UCI, the init
 * script or the loopback REST API. The browser never sees the API secret.
 */
'use strict';
'require baseclass';
'require rpc';
'require ui';
'require dom';

function decl(method, params, opts) {
	const spec = {
		object: 'flclash',
		method: method,
		expect: { '': {} }
	};
	if (params && params.length)
		spec.params = params;
	if (opts)
		for (const key in opts)
			spec[key] = opts[key];

	const fn = rpc.declare(spec);

	/* A synchronous throw from rpc.declare() used to bypass every .catch()
	 * in the views. Always hand back a promise, and never log the payload:
	 * it can contain a subscription URL or the API key. */
	function invoke(ctx, args) {
		try {
			return Promise.resolve(fn.apply(ctx, args));
		} catch (error) {
			return Promise.reject(error);
		}
	}

	return function() {
		let args = Array.prototype.slice.call(arguments);
		const arg0 = args[0];

		/* rpc.declare() without a params list drops every argument on the way
		 * out, so this path is only for argument-less calls. */
		if (!params || !params.length)
			return invoke(this, args);

		/* rpc.declare() copies positional arguments into the named parameter list
		 * (params[name] = args[index]). Callers that pass a single object — the
		 * shape every other LuCI app uses — would otherwise send the whole object
		 * as the *value* of the first parameter: ubus then validates it against a
		 * string/number slot, answers "Invalid argument" and the page silently
		 * shows blank results. Normalise object calls into positional scalars. */
		if (args.length === 1 && arg0 && typeof(arg0) === 'object' && !Array.isArray(arg0))
			args = params.map((name) => arg0[name]);

		return invoke(this, args);
	};
}

const callers = {
	getStatus: decl('get_status'),
	getHealth: decl('get_health'),
	getRuntime: decl('get_runtime'),
	getLogs: decl('get_logs', [ 'lines', 'keyword', 'source' ]),
	getConnectivity: decl('get_connectivity', [ 'site' ], { nobatch: true }),
	getOutbound: decl('get_outbound'),
	refreshIpinfo: decl('refresh_ipinfo'),
	getVersions: decl('get_versions'),
	getConfig: decl('get_config'),
	getSystemProxy: decl('get_system_proxy'),
	listProfiles: decl('list_profiles'),
	getProfileRaw: decl('get_profile_raw', [ 'id' ]),
	listProxies: decl('list_proxies'),
	listRules: decl('list_rules'),
	listRuleProviders: decl('list_rule_providers'),
	getDnsConfig: decl('get_dns_config'),
	queryDns: decl('query_dns', [ 'name', 'type' ]),
	listDnsQueries: decl('list_dns_queries'),
	listSnapshots: decl('list_snapshots'),
	getMixin: decl('get_mixin'),
	getTask: decl('get_task', [ 'id' ]),
	getUpdateStatus: decl('get_update_status'),
	getGeoStatus: decl('get_geo_status'),
	webuiToken: decl('webui_token'),
	secretMeta: decl('get_secret_meta'),
	setSecret: decl('set_secret', [ 'secret' ]),
	setService: decl('set_service', [ 'action' ]),
	saveClient: decl('save_client', [ 'options' ]),
	saveDns: decl('save_dns', [ 'dns' ]),
	apply: decl('apply'),
	updateGeo: decl('update_geo'),
	importProfile: decl('import_profile', [ 'url', 'user_agent' ]),
	importLocalProfile: decl('import_local_profile', [ 'name', 'text' ]),
	updateProfile: decl('update_profile', [ 'id' ]),
	updateAllProfiles: decl('update_all_profiles'),
	applyProfile: decl('apply_profile', [ 'id' ]),
	patchProfile: decl('patch_profile', [ 'id', 'patch' ]),
	deleteProfile: decl('delete_profile', [ 'id' ]),
	saveProfileRaw: decl('save_profile_raw', [ 'id', 'text' ]),
	selectProxy: decl('select_proxy', [ 'group', 'name' ]),
	testProxy: decl('test_proxy', [ 'name', 'group' ]),
	testGroup: decl('test_group', [ 'group' ]),
	updateRuleProvider: decl('update_rule_provider', [ 'name' ]),
	updateProxyProvider: decl('update_proxy_provider', [ 'name' ]),
	saveAcl: decl('save_acl', [ 'acl' ]),
	saveMixin: decl('save_mixin', [ 'text' ]),
	validateConfig: decl('validate_config', [ 'text' ]),
	flushDns: decl('flush_dns'),
	getDnsEngine: decl('get_dns_engine'),
	dnsEngineQueries: decl('dns_engine_queries', [ 'limit', 'q' ]),
	flushDnsEngine: decl('flush_dns_engine'),
	reloadDnsEngine: decl('reload_dns_engine'),
	updateDnsEngineRules: decl('update_dns_engine_rules'),
	resolveDnsEngine: decl('resolve_dns_engine', [ 'name', 'type' ]),
	closeConnection: decl('close_connection', [ 'id' ]),
	createSnapshot: decl('create_snapshot', [ 'label' ]),
	restoreSnapshot: decl('restore_snapshot', [ 'name' ]),
	deleteSnapshot: decl('delete_snapshot', [ 'name' ]),
	uploadSnapshot: decl('upload_snapshot', [ 'path' ]),
	cleanLogs: decl('clean_logs')
};

const MODES = {
	proxy: [ 'off', 'redirect', 'tproxy', 'tun' ],
	ipv6: [ 'proxy', 'off', 'direct' ],
	quic: [ 'proxy', 'reject', 'bypass' ],
	acl: [ 'all', 'allow', 'block' ],
	dns: [ 'fake-ip', 'redir-host', 'mixed' ],
	run: [ 'rule', 'global', 'direct' ],
	log: [ 'silent', 'error', 'warning', 'info', 'debug' ]
};

const SITES = [
	{ type: 'baidu', name: _('百度'), url: 'https://www.baidu.com/' },
	{ type: 'bilibili', name: _('哔哩哔哩'), url: 'https://www.bilibili.com/' },
	{ type: 'jd', name: _('京东'), url: 'https://www.jd.com/' },
	{ type: 'qq', name: _('腾讯'), url: 'https://www.qq.com/' },
	{ type: 'mihoyo', name: _('米哈游'), url: 'https://ys.mihoyo.com/' },
	{ type: 'wanmei', name: _('完美世界'), url: 'https://yh.wanmei.com/' },
	{ type: 'google', name: _('Google'), url: 'https://www.google.com/' },
	{ type: 'github', name: _('GitHub'), url: 'https://github.com/' },
	{ type: 'youtube', name: _('YouTube'), url: 'https://www.youtube.com/' },
	{ type: 'x', name: _('X'), url: 'https://x.com/' },
	{ type: 'cloudflare', name: _('Cloudflare'), url: 'https://www.cloudflare.com/' }
];

function fmtBytes(bytes) {
	const n = Number(bytes || 0);
	if (!isFinite(n) || n <= 0)
		return '0 B';
	const units = [ 'B', 'KiB', 'MiB', 'GiB', 'TiB' ];
	let i = 0, v = n;
	while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
	return (i === 0 ? v.toFixed(0) : v.toFixed(v < 10 ? 2 : 1)) + ' ' + units[i];
}

function fmtDuration(seconds) {
	const s = Math.max(0, Number(seconds || 0) | 0);
	const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600),
	      m = Math.floor(s % 3600 / 60), sec = s % 60;
	if (d) return _('%dd %dh').format(d, h);
	if (h) return _('%dh %dm').format(h, m);
	if (m) return _('%dm %ds').format(m, sec);
	return _('%ds').format(sec);
}

function fmtDate(epoch) {
	const t = Number(epoch || 0);
	if (!isFinite(t) || t <= 0)
		return '—';
	const d = new Date(t > 1e12 ? t : t * 1000);
	return d.toLocaleString();
}

function listToText(list) {
	return (Array.isArray(list) ? list : (list ? [ list ] : [])).join('\n');
}

function textToList(text) {
	const seen = Object.create(null), out = [];
	for (let item of String(text || '').split(/[\r\n,;]+/)) {
		item = item.trim();
		if (!item || seen[item])
			continue;
		seen[item] = true;
		out.push(item);
	}
	return out;
}

function taskError(res) {
	if (res == null)
		return _('The backend returned no result.');
	if (typeof res === 'string')
		return _(res);
	const msg = res.error || res.message || null;
	return msg ? _(msg) : null;
}

/* In-flight waiters are tracked so navigation can stop them. LuCI keeps view
 * instances alive after a page change; without this a 3–5 minute task kept
 * polling (and could notify) long after the user left the page. */
const activeWaiters = new Set();

function waitTask(id, timeout) {
	/* Never poll for longer than five minutes, whatever a caller asks for. */
	const deadline = Date.now() + Math.min(Number(timeout) || 180000, 300000);
	let timer = null, settled = false, rejectFn = null;
	const waiter = {
		cancel: function () {
			const error = new Error(_('Navigation cancelled the task.'));
			error.flclashCancelled = true;
			finish(rejectFn, error);
		}
	};

	function finish(fn, value) {
		if (settled)
			return;
		settled = true;
		if (timer) {
			window.clearTimeout(timer);
			timer = null;
		}
		activeWaiters.delete(waiter);
		if (fn)
			fn(value);
	}

	activeWaiters.add(waiter);
	const promise = new Promise((resolve, reject) => {
		rejectFn = reject;
		let consecutiveErrors = 0;
		const tick = () => {
			callers.getTask({ id: id }).then((raw) => {
				consecutiveErrors = 0;
				if (settled)
					return;
				/* The REST API answers {"task": {...}}; the rpcd adapter
				 * unwraps it, but keep one tolerant level here so an older
				 * backend never looks "still running" until the deadline. */
				const task = (raw && typeof raw === 'object' && raw.task && typeof raw.task === 'object')
					? raw.task : raw;
				if (task == null)
					return finish(reject, new Error(_('The task does not exist.')));
				if (task.error && !task.state)
					return finish(reject, new Error(task.error));
				const state = task.state || task.status;
				if (state === 'done' || state === 'success')
					return finish(resolve, task.result !== undefined ? task.result : task);
				if (state === 'failed' || task.error)
					return finish(reject, new Error(task.error || _('The task failed.')));
				if (Date.now() > deadline)
					return finish(reject, new Error(_('Timed out waiting for the task.')));
				timer = window.setTimeout(tick, 1200);
			}).catch((error) => {
				if (settled)
					return;
				consecutiveErrors++;
				if (consecutiveErrors >= 3 || Date.now() > deadline)
					return finish(reject, error);
				timer = window.setTimeout(tick, 1500);
			});
		};
		tick();
	});
	promise.cancel = waiter.cancel;
	return promise;
}

function cancelAllTasks() {
	activeWaiters.forEach((waiter) => waiter.cancel());
}

/* Run a caller that may answer synchronously or with { taskId }. */
function run(caller, params, timeout) {
	return Promise.resolve(caller(params || {})).then((res) => {
		const err = taskError(res);
		if (err)
			throw new Error(err);
		if (res && res.taskId != null)
			return waitTask(res.taskId, timeout);
		return res;
	});
}

/* ---------------------------------------------------------------- bubbles
 * One fixed container shared by every view. A bubble never reflows the page
 * (the old inline banners did) and never stacks up from a 5 s poll: a bubble
 * with the same `key` is updated in place, the list is capped, and every
 * bubble can be dismissed by hand. */
const BUBBLE_LIMIT = 4;
const bubbleItems = [];
const bubbleByKey = Object.create(null);
let bubbleContainer = null;

function bubbleRoot() {
	if (bubbleContainer && bubbleContainer.parentNode)
		return bubbleContainer;
	bubbleContainer = E('div', { 'class': 'flclash-bubbles', 'role': 'region', 'aria-label': _('Notifications') });
	document.body.appendChild(bubbleContainer);
	return bubbleContainer;
}

function closeBubble(key) {
	if (key) {
		if (bubbleByKey[key])
			bubbleByKey[key].close();
		return;
	}
	bubbleItems.slice().forEach((item) => item.close());
}

function showBubble(message, type, opts) {
	opts = opts || {};
	const key = opts.key || null;
	if (key && bubbleByKey[key]) {
		bubbleByKey[key].update(message, type, opts);
		return bubbleByKey[key];
	}

	const isModal = !!(opts.content || (opts.actions && opts.actions.length && key !== 'flclash-api'));
	const el = E('div', { 'class': isModal ? 'flclash-modal' : 'flclash-bubble' });
	const backdrop = isModal ? E('div', { 'class': 'flclash-modal-backdrop' }, [ el ]) : null;
	let onEsc = null;

	const handle = {
		element: el,
		key: key,
		result: null,
		closed: false,
		timer: null,
		onClose: null,
		close: function () {
			if (handle.closed)
				return;
			handle.closed = true;
			if (handle.timer) {
				window.clearTimeout(handle.timer);
				handle.timer = null;
			}
			if (onEsc) {
				document.removeEventListener('keydown', onEsc);
				onEsc = null;
			}
			const host = backdrop || el;
			if (host.parentNode)
				host.parentNode.removeChild(host);
			const i = bubbleItems.indexOf(handle);
			if (i >= 0)
				bubbleItems.splice(i, 1);
			if (key && bubbleByKey[key] === handle)
				delete bubbleByKey[key];
			const cb = handle.onClose;
			handle.onClose = null;
			if (cb)
				cb();
		},
		update: function (msg, kind, o) {
			o = o || {};
			kind = kind || type || 'info';
			if (isModal) {
				const hasTextarea = (o.content || []).some((n) => n && (n.tagName === 'TEXTAREA' || (n.querySelector && n.querySelector('textarea'))));
				el.className = 'flclash-modal flclash-modal-' + kind + (hasTextarea ? ' is-wide' : '');
				const closeBtn = E('button', {
					'type': 'button',
					'class': 'flclash-modal-close',
					'title': _('Close'),
					'aria-label': _('Close'),
					'click': (ev) => { ev.preventDefault(); handle.close(); }
				}, [ '×' ]);
				const head = E('div', { 'class': 'flclash-modal-head' }, [
					E('strong', { 'class': 'flclash-modal-title' }, o.title || _('Notice')),
					closeBtn
				]);
				const body = E('div', { 'class': 'flclash-modal-body' });
				if (msg != null && msg !== '') {
					body.appendChild(E('div', { 'class': 'flclash-bubble-message' },
						(typeof msg === 'string' || typeof msg === 'number') ? String(msg) : msg));
				}
				(o.content || []).forEach((node) => { if (node) body.appendChild(node); });
				const nodes = [ head, body ];
				if (o.actions && o.actions.length) {
					const foot = E('div', { 'class': 'flclash-modal-foot' });
					o.actions.forEach((action) => {
						foot.appendChild(E('button', {
							'type': 'button',
							'class': 'btn cbi-button ' + (action.cls || ''),
							'click': (ev) => {
								ev.preventDefault();
								if (action.click)
									action.click(handle);
							}
						}, [ action.label ]));
					});
					nodes.push(foot);
				}
				dom.content(el, nodes);
			} else {
				el.className = 'flclash-bubble flclash-bubble-' + kind;
				const body = E('div', { 'class': 'flclash-bubble-body' });
				if (o.title)
					body.appendChild(E('strong', { 'class': 'flclash-bubble-title' }, o.title));
				if (msg != null && msg !== '') {
					body.appendChild(E('div', { 'class': 'flclash-bubble-message' },
						(typeof msg === 'string' || typeof msg === 'number') ? String(msg) : msg));
				}
				if (o.actions && o.actions.length) {
					const bar = E('div', { 'class': 'flclash-bubble-actions' });
					o.actions.forEach((action) => {
						bar.appendChild(E('button', {
							'type': 'button',
							'class': 'btn cbi-button ' + (action.cls || ''),
							'click': (ev) => {
								ev.preventDefault();
								if (action.click)
									action.click(handle);
							}
						}, [ action.label ]));
					});
					body.appendChild(bar);
				}
				dom.content(el, [
					E('span', { 'class': 'flclash-bubble-dot', 'aria-hidden': 'true' }),
					body,
					E('button', {
						'type': 'button',
						'class': 'flclash-bubble-close',
						'title': _('Close'),
						'aria-label': _('Close'),
						'click': (ev) => { ev.preventDefault(); handle.close(); }
					}, [ '×' ])
				]);
			}
			handle.onClose = o.onClose || null;
			if (handle.timer) {
				window.clearTimeout(handle.timer);
				handle.timer = null;
			}
			const ms = o.timeout != null ? o.timeout
				: ((isModal || (o.actions && o.actions.length)) ? 0 : (kind === 'error' ? 9000 : 5000));
			if (ms > 0)
				handle.timer = window.setTimeout(handle.close, ms);
		}
	};

	if (isModal) {
		onEsc = (ev) => {
			if (ev.key === 'Escape' && bubbleItems[bubbleItems.length - 1] === handle)
				handle.close();
		};
		document.addEventListener('keydown', onEsc);
		backdrop.addEventListener('click', (ev) => {
			if (ev.target === backdrop && !(opts.content && opts.content.length))
				handle.close();
		});
		document.body.appendChild(backdrop);
	} else {
		bubbleRoot().appendChild(el);
	}
	bubbleItems.push(handle);
	if (key)
		bubbleByKey[key] = handle;
	handle.update(message, type, opts);
	if (!isModal) {
		while (bubbleItems.filter((item) => !item.element.classList.contains('flclash-modal')).length > BUBBLE_LIMIT) {
			const oldest = bubbleItems.find((item) => item !== handle && !item.key && !item.element.classList.contains('flclash-modal'));
			if (!oldest)
				break;
			oldest.close();
		}
	}
	return handle;
}

/* Promise-returning confirmation bubble. Used wherever ui.confirm() used to
 * block the page; cancelling or dismissing resolves false. */
function confirmBubble(title, message, opts) {
	opts = opts || {};
	const key = opts.key || ('confirm:' + title + ':' + String(message));
	const existing = bubbleByKey[key];
	if (existing && existing.result)
		return existing.result;

	let settle;
	const result = new Promise((resolve) => { settle = resolve; });
	let handle;
	handle = showBubble(message, opts.danger ? 'error' : 'info', {
		key: key,
		title: title,
		timeout: 0,
		actions: [
			{ label: opts.cancelLabel || _('Cancel'), cls: '', click: () => { settle(false); handle.close(); } },
			{ label: opts.confirmLabel || _('OK'),
				cls: opts.danger ? 'cbi-button-negative' : 'cbi-button-positive',
				click: () => { settle(true); handle.close(); } }
		],
		onClose: () => settle(false)
	});
	handle.result = result;
	return result;
}

/* LuCI keeps view instances alive after navigation. Stop in-flight tasks and
 * drop pending bubbles so neither leaks into the next page. */
window.addEventListener('hashchange', () => {
	cancelAllTasks();
	closeBubble();
});

function openWebui() {
	return Promise.resolve(callers.webuiToken()).then((res) => {
		if (!res || res.code !== 0) {
			notifyError((res && res.error) || _('Failed to mint a jump token.'));
			return;
		}
		const rawHost = window.location.hostname;
		const host = (rawHost.indexOf(':') >= 0 && rawHost.charAt(0) !== '[')
			? '[' + rawHost + ']' : rawHost;
		const base = window.location.protocol + '//' + host + ':' + res.webui_port + res.webui_path;
		window.open(base + (base.indexOf('?') === -1 ? '?' : '&') + 'secret=' + encodeURIComponent(res.token),
			'_blank', 'noopener,noreferrer');
	}).catch(notifyError);
}

function notifyError(error) {
	if (error && error.flclashCancelled)
		return;
	showBubble(error && error.message ? error.message : String(error), 'error');
}

function notifyOk(message) {
	showBubble(message, 'success');
}

function stateChip(text, level) {
	return E('span', { 'class': 'label ' + (level || '') }, text);
}

return baseclass.extend({
	MODES: MODES,
	SITES: SITES,
	status: callers.getStatus,
	health: callers.getHealth,
	runtime: callers.getRuntime,
	logs: callers.getLogs,
	connectivity: callers.getConnectivity,
	outbound: callers.getOutbound,
	refreshIpinfo: callers.refreshIpinfo,
	versions: callers.getVersions,
	config: callers.getConfig,
	getConfig: callers.getConfig, /* alias used by client.js */
	systemProxy: callers.getSystemProxy,
	profiles: callers.listProfiles,
	profileRaw: callers.getProfileRaw,
	proxies: callers.listProxies,
	rules: callers.listRules,
	ruleProviders: callers.listRuleProviders,
	dnsConfig: callers.getDnsConfig,
	queryDns: callers.queryDns,
	dnsQueries: callers.listDnsQueries,
	snapshots: callers.listSnapshots,
	mixin: callers.getMixin,
	task: callers.getTask,
	updateStatus: callers.getUpdateStatus,
	geoStatus: callers.getGeoStatus,
	setService: callers.setService,
	saveClient: callers.saveClient,
	saveDns: callers.saveDns,
	apply: callers.apply,
	updateGeo: callers.updateGeo,
	importProfile: callers.importProfile,
	importLocalProfile: callers.importLocalProfile,
	updateProfile: callers.updateProfile,
	updateAllProfiles: callers.updateAllProfiles,
	applyProfile: callers.applyProfile,
	patchProfile: callers.patchProfile,
	deleteProfile: callers.deleteProfile,
	saveProfileRaw: callers.saveProfileRaw,
	selectProxy: callers.selectProxy,
	testProxy: callers.testProxy,
	testGroup: callers.testGroup,
	updateRuleProvider: callers.updateRuleProvider,
	updateProxyProvider: callers.updateProxyProvider,
	saveAcl: callers.saveAcl,
	saveMixin: callers.saveMixin,
	validateConfig: callers.validateConfig,
	flushDns: callers.flushDns,
	dnsEngine: callers.getDnsEngine,
	dnsEngineQueries: callers.dnsEngineQueries,
	flushDnsEngine: callers.flushDnsEngine,
	reloadDnsEngine: callers.reloadDnsEngine,
	updateDnsEngineRules: callers.updateDnsEngineRules,
	resolveDnsEngine: callers.resolveDnsEngine,
	closeConnection: callers.closeConnection,
	createSnapshot: callers.createSnapshot,
	restoreSnapshot: callers.restoreSnapshot,
	deleteSnapshot: callers.deleteSnapshot,
	uploadSnapshot: callers.uploadSnapshot,
	cleanLogs: callers.cleanLogs,
	secretMeta: callers.secretMeta,
	setSecret: callers.setSecret,
	openWebui: openWebui,
	run: run,
	waitTask: waitTask,
	fmtBytes: fmtBytes,
	fmtDuration: fmtDuration,
	fmtDate: fmtDate,
	listToText: listToText,
	textToList: textToList,
	notifyError: notifyError,
	notifyOk: notifyOk,
	showBubble: showBubble,
	notifyBubble: showBubble,
	closeBubble: closeBubble,
	confirmBubble: confirmBubble,
	cancelAllTasks: cancelAllTasks,
	stateChip: stateChip
});
