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

	return function() {
		let args = Array.prototype.slice.call(arguments);
		const arg0 = args[0];

		/* rpc.declare() without a params list drops every argument on the way
		 * out: the request carries an empty parameter array, so the rpcd
		 * handler sees `req.args == {}` and rejects the payload. That is how
		 * import_profile answered "only http(s) subscriptions or supported
		 * share links are accepted" for every valid subscription URL. Keep the
		 * no-params path for argument-less calls, but make a forgotten params
		 * list loud instead of returning blank data. */
		if (!params || !params.length) {
			if (arg0 && typeof(arg0) === 'object' && !Array.isArray(arg0) &&
			    Object.keys(arg0).length > 0)
				console.error('flclash: ' + method + '() declares no params, dropping ' +
					JSON.stringify(arg0));
			return fn.apply(this, args);
		}

		/* rpc.declare() copies positional arguments into the named parameter list
		 * (params[name] = args[index]). Callers that pass a single object — the
		 * shape every other LuCI app uses — would otherwise send the whole object
		 * as the *value* of the first parameter: ubus then validates it against a
		 * string/number slot, answers "Invalid argument" and the page silently
		 * shows blank results. Normalise object calls into positional scalars. */
		if (args.length === 1 && arg0 && typeof(arg0) === 'object' && !Array.isArray(arg0))
			args = params.map((name) => arg0[name]);

		return fn.apply(this, args);
	};
}

const callers = {
	getStatus: decl('get_status'),
	getHealth: decl('get_health'),
	getRuntime: decl('get_runtime'),
	getLogs: decl('get_logs', [ 'lines', 'keyword', 'source' ]),
	getConnectivity: decl('get_connectivity', [ 'site' ], { nobatch: true }),
	getOutbound: decl('get_outbound'),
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
	webuiToken: decl('webui_token'),
	secretMeta: decl('get_secret_meta'),
	setSecret: decl('set_secret', [ 'secret' ]),
	setService: decl('set_service', [ 'action' ]),
	saveClient: decl('save_client', [ 'options' ]),
	saveDns: decl('save_dns', [ 'dns' ]),
	apply: decl('apply'),
	switchCore: decl('switch_core', [ 'core' ]),
	updateCore: decl('update_core', [ 'core' ]),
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
	closeConnection: decl('close_connection', [ 'id' ]),
	createSnapshot: decl('create_snapshot', [ 'label' ]),
	restoreSnapshot: decl('restore_snapshot', [ 'name' ]),
	deleteSnapshot: decl('delete_snapshot', [ 'name' ]),
	uploadSnapshot: decl('upload_snapshot'),
	cleanLogs: decl('clean_logs')
};

const MODES = {
	proxy: [ 'off', 'redirect', 'tproxy', 'tun' ],
	ipv6: [ 'proxy', 'off', 'direct' ],
	quic: [ 'proxy', 'reject', 'bypass' ],
	acl: [ 'all', 'allow', 'block' ],
	dns: [ 'fake-ip', 'redir-host', 'mixed' ],
	run: [ 'rule', 'global', 'direct' ],
	core: [ 'mihomo', 'sing-box' ],
	log: [ 'silent', 'error', 'warning', 'info', 'debug' ]
};

const SITES = [
	{ type: 'baidu', name: _('Baidu'), url: 'https://www.baidu.com/' },
	{ type: 'bilibili', name: _('Bilibili'), url: 'https://www.bilibili.com/' },
	{ type: 'jd', name: _('JD'), url: 'https://www.jd.com/' },
	{ type: 'google', name: _('Google'), url: 'https://www.google.com/' },
	{ type: 'github', name: _('GitHub'), url: 'https://github.com/' },
	{ type: 'youtube', name: _('YouTube'), url: 'https://www.youtube.com/' }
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

function waitTask(id, timeout) {
	const deadline = Date.now() + (timeout || 180000);
	return new Promise((resolve, reject) => {
		const tick = () => {
			callers.getTask({ id: id }).then((task) => {
				if (task == null)
					return reject(new Error(_('The task does not exist.')));
				if (task.error && !task.state)
					return reject(new Error(task.error));
				const state = task.state || task.status;
				if (state === 'done' || state === 'success') {
					return resolve(task.result !== undefined ? task.result : task);
				}
				if (state === 'failed' || task.error) {
					return reject(new Error(task.error || _('The task failed.')));
				}
				if (Date.now() > deadline)
					return reject(new Error(_('Timed out waiting for the task.')));
				window.setTimeout(tick, 1200);
			}).catch(reject);
		};
		tick();
	});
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

function openWebui() {
	return Promise.resolve(callers.webuiToken()).then((res) => {
		if (!res || res.code !== 0) {
			ui.addNotification(null, E('p', {}, (res && res.error) || _('Failed to mint a jump token.')), 'error');
			return;
		}
		const host = window.location.hostname;
		const base = window.location.protocol + '//' + host + ':' + res.webui_port + res.webui_path;
		window.open(base + (base.indexOf('?') === -1 ? '?' : '&') + 'secret=' + encodeURIComponent(res.token),
			'_blank', 'noopener,noreferrer');
	});
}

function notifyError(error) {
	ui.addNotification(null, E('p', {}, error && error.message ? error.message : String(error)), 'error');
}

function notifyOk(message) {
	ui.addNotification(null, E('p', {}, message), 'info');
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
	setService: callers.setService,
	saveClient: callers.saveClient,
	saveDns: callers.saveDns,
	apply: callers.apply,
	switchCore: callers.switchCore,
	updateCore: callers.updateCore,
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
	stateChip: stateChip
});
