/*
 * FlClash — Client Settings.
 *
 * Native LuCI form: UCI is the source of truth, so "Save & Apply" persists the
 * options and the procd reload trigger restarts only what changed. The runtime
 * status strip is polled through the rpcd object.
 */
'use strict';
'require view';
'require form';
'require uci';
'require ui';
'require poll';
'require dom';
'require network';
'require tools.firewall as fwtool';
'require flclash.compat';
'require flclash as fc';

const V4_DATATYPE = 'or(ip4addr, cidr4)';
const V6_DATATYPE = 'or(ip6addr, cidr6)';

function validPortRange(value) {
	if (!value)
		return true;
	const m = /^([0-9]{1,5})(?:-([0-9]{1,5}))?$/.exec(value);
	if (!m)
		return false;
	const start = Number(m[1]);
	if (start < 1 || start > 65535)
		return false;
	if (m[2] == null)
		return true;
	const end = Number(m[2]);
	return end >= start && end <= 65535;
}

function validPlainIp(value) {
	if (/^([0-9]{1,3}\.){3}[0-9]{1,3}$/.test(value))
		return value.split('.').every((oct) => Number(oct) <= 255);
	return /^[0-9A-Fa-f:]+$/.test(value) && value.includes(':');
}

function takeoverText(state, mode) {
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
		return _('Redirect / TPROXY');
	default:
		return _('Off');
	}
}

/* Persistent status card: the skeleton is built once and only text/classes are
 * updated on poll, so the WebUI button never gets replaced under the cursor. */
function createServiceStrip(controller) {
	const dot = E('span', { 'class': 'flc-status-dot' });
	const mainText = E('span', { 'class': 'flc-status-main-text' }, _('Collecting data...'));
	const takeoverBadge = E('span', { 'class': 'label flc-status-takeover' }, '');
	const versionText = E('span', { 'class': 'flc-status-version' }, '');
	const apiChip = E('span', { 'class': 'label' }, '');
	const bootChip = E('span', { 'class': 'label' }, '');
	const openBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-action flc-webui-btn',
		'click': ui.createHandlerFn(controller, () => fc.openWebui())
	}, [ _('Open WebUI') ]);
	const showWebui = uci.get('flclash', 'webui', 'enabled') !== '0';
	const root = E('div', { 'class': 'flc-status-card' }, [
		E('div', { 'class': 'flc-status-main' }, [
			E('div', { 'class': 'flc-status-title-row' }, [ dot, mainText, takeoverBadge ]),
			versionText
		]),
		E('div', { 'class': 'flc-status-side' }, [
			E('div', { 'class': 'flc-status-chips' }, [ apiChip, bootChip ]),
			...(showWebui ? [ openBtn ] : [])
		])
	]);

	function update(s) {
		s = s || {};
		const running = !!s.running;
		const enabled = !!s.enabled;
		const api = !!s.api_running;
		const takeover = s.takeover || 'off';
		const proxyMode = s.proxy_mode || '';
		dot.className = 'flc-status-dot ' + (running ? 'is-on' : 'is-off');
		mainText.textContent = running ? _('Core running') : _('Core stopped');
		takeoverBadge.textContent = _('Takeover: %s').format(takeoverText(takeover, proxyMode));
		takeoverBadge.className = 'label flc-status-takeover' + (takeover !== 'off' ? ' success' : '');
		const coreName = s.core || 'sing-box';
		let ver = s.core_version || '';
		if (ver && ver.indexOf(coreName) !== 0)
			ver = coreName + ' ' + ver;
		versionText.textContent = (ver || coreName) + ' · mixed ' + (s.mixed_port || 7892);
		apiChip.textContent = api ? _('API running') : _('API stopped');
		apiChip.className = 'label ' + (api ? 'success' : 'warning');
		bootChip.textContent = enabled ? _('Boot enabled') : _('Boot disabled');
		bootChip.className = 'label' + (enabled ? '' : '');
	}

	update({});
	return { element: root, update: update };
}

/* WebUI/API key: masked value + rotate form. The full secret is never
 * rendered — rotate to a new one (typed or generated) and hand it to clients. */
function webuiSecretBox(controller) {
	const chip = E('span', { 'class': 'label flc-secret-chip' }, _('Collecting data...'));
	const input = E('input', {
		'class': 'cbi-input-text flc-secret-input',
		'type': 'text',
		'autocomplete': 'off',
		'spellcheck': 'false',
		'placeholder': _('New key, 16-64 chars')
	});
	const hint = E('div', { 'class': 'flc-secret-hint' }, _('Leave empty to keep it; 16-64 chars; takes effect immediately.'));
	const wrap = E('div', { 'class': 'flc-secret-box' }, [
		E('div', { 'class': 'flc-secret-row' }, [ chip, input ])
	]);

	function apply(secret) {
		return Promise.resolve(fc.run(fc.setSecret, { secret: secret })).then((res) => {
			if (res && res.masked)
				dom.content(chip, _('Current: %s').format(res.masked));
			input.value = '';
			fc.notifyOk(_('WebUI key updated.'));
			return refresh();
		}).catch((error) => fc.notifyError(error));
	}

	const generate = E('button', {
		'type': 'button',
				'class': 'btn cbi-button',
		'click': ui.createHandlerFn(controller, () => {
			const bytes = new Uint8Array(16);
			window.crypto.getRandomValues(bytes);
			const hex = Array.prototype.map.call(bytes, (b) => ('0' + b.toString(16)).slice(-2)).join('');
			input.value = hex;
			input.focus();
			input.select();
		})
	}, [ _('Generate') ]);

	const save = E('button', {
		'type': 'button',
				'class': 'btn cbi-button cbi-button-action',
		'click': ui.createHandlerFn(controller, () => {
			const secret = String(input.value || '').trim();
			if (!secret)
				return Promise.resolve(fc.notifyError(_('Type or generate a key first.')));
			return apply(secret);
		})
	}, [ _('Apply') ]);

	const btnGroup = E('div', { 'class': 'flc-secret-btns' }, [ generate, save ]);
	wrap.firstChild.appendChild(btnGroup);
	wrap.appendChild(hint);

	function refresh() {
		return L.resolveDefault(fc.secretMeta(), {}).then((meta) => {
			/* get_secret_meta only reports whether a key exists: it lives in
			 * the read scope, so no fragment of the key is exposed. */
			dom.content(chip, (meta && meta.configured)
				? _('A key is configured')
				: _('Not configured'));
		}).catch(() => {
			dom.content(chip, _('Unknown'));
		});
	}

	return { element: wrap, refresh: refresh };
}

/* ---------------------------------------------------------------- manual node
 *
 * Group-less, source-less picker: one flat list of every node across every
 * subscription. Nodes are grouped visually under an <optgroup> label naming
 * their subscription so it is always clear which subscription a node belongs
 * to — but the user never has to pick a group or a subscription first.
 * Selecting a node from another subscription switches to that subscription
 * (skipping global mixin rules that target absent groups) and then selects
 * the node by name.
 */
function manualNodePicker(state, controller) {
	const nodeSel = E('select', { 'class': 'cbi-input-select flclash-node-select' });
	const noteText = E('span', { 'class': 'flc-node-note-text' });
	const srcChip = E('span', { 'class': 'flc-src-chip' });
	const note = E('div', { 'class': 'flclash-node-note' }, [ noteText, srcChip ]);
	let current = state || { groups: [], nodes: [] };
	let sources = [];
	let activeProfileId = '';
	let choices = [];

	function withBusy(btn, label, fn) {
		if (btn._flclashBusy)
			return Promise.resolve();
		btn._flclashBusy = true;
		btn.disabled = true;
		dom.content(btn, _('Working…'));
		return Promise.resolve().then(fn).catch((error) => fc.notifyError(error)).finally(() => {
			btn._flclashBusy = false;
			btn.disabled = false;
			dom.content(btn, label);
		});
	}

	function currentNodeName() {
		if (current.running === false && current.pending && current.pending.name)
			return current.pending.name;
		const groups = (current.groups || []).filter((g) =>
			g.selectable !== false && [ 'selector', 'select' ].includes(String(g.type || '').toLowerCase()));
		const main = groups.find((g) => g.name !== 'GLOBAL' && /节点选择|selector|proxy/i.test(g.name)) ||
			groups.find((g) => g.name !== 'GLOBAL') || groups[0];
		return (main && main.now) || '';
	}

	function paintNodes() {
		const prevChoice = choices[Number(nodeSel.value)];
		const defaultName = currentNodeName();
		const nodesHtml = [];
		choices = [];
		for (const src of sources) {
			const list = src.nodes || [];
			if (!list.length)
				continue;
			const label = (src.name || src.id) + (src.active ? ' ✓' : '');
			const opts = list.map((name) => {
				const idx = choices.length;
				choices.push({ profileId: src.id, sourceName: label, name: name });
				return E('option', { 'value': String(idx) }, name);
			});
			nodesHtml.push(E('optgroup', { 'label': label }, opts));
		}
		if (!nodesHtml.length && (current.nodes || []).length) {
			const opts = current.nodes.filter((n) => !n.isGroup).map((n) => {
				const idx = choices.length;
				choices.push({ profileId: activeProfileId, sourceName: '', name: n.name });
				return E('option', { 'value': String(idx) }, n.name);
			});
			nodesHtml.push(...opts);
		}
		dom.content(nodeSel, nodesHtml.length
			? nodesHtml
			: [ E('option', { 'value': '' }, _('No nodes parsed from this profile.')) ]);

		// Keep a user's in-progress dropdown pick across background polls; track
		// by (subscription, node) identity so deletions never shift the pick.
		const kept = prevChoice
			? choices.findIndex((c) => c.profileId === prevChoice.profileId && c.name === prevChoice.name)
			: -1;
		if (kept >= 0)
			nodeSel.value = String(kept);
		else {
			const hit = choices.findIndex((c) => c.name === defaultName && (!activeProfileId || c.profileId === activeProfileId));
			const fallback = hit >= 0 ? hit : choices.findIndex((c) => c.name === defaultName);
			if (fallback >= 0)
				nodeSel.value = String(fallback);
		}

		const cur = currentNodeName();
		noteText.textContent = cur
			? (current.running === false
				? _('Pre-selected: %s. It applies when the core starts.').format(cur)
				: _('Current: %s').format(cur))
			: _('Current: %s').format('—');
		const activeSrc = sources.find((s) => s.id === activeProfileId) || sources.find((s) => s.active);
		if (activeSrc && activeSrc.name && cur) {
			srcChip.textContent = activeSrc.name;
			srcChip.style.display = '';
		} else {
			srcChip.style.display = 'none';
		}
	}

	let lastSig = '';
	function update(next) {
		if (!next || !Array.isArray(next.groups))
			return;
		current = next;
		paint();
	}

	function paint() {
		const sig = JSON.stringify([
			!!current.running,
			(current.groups || []).map((g) => [ g.name, g.now, g.selectable ]),
			(current.nodes || []).map((n) => n.name),
			sources.map((s) => [ s.id, s.active, (s.nodes || []).length, (s.nodes || []).join(',') ])
		]);
		if (sig === lastSig)
			return;
		lastSig = sig;
		paintNodes();
	}

	function refreshCatalog() {
		return Promise.resolve(fc.nodeCatalog()).then((cat) => {
			if (cat && Array.isArray(cat.sources)) {
				sources = cat.sources;
				activeProfileId = cat.activeProfile || (sources.find((s) => s.active) || {}).id || '';
				paint();
			}
		}).catch(() => {});
	}

	const applyBtn = E('button', {
		'type': 'button',
		'class': 'btn cbi-button cbi-button-action',
		'click': ui.createHandlerFn(controller, () => withBusy(applyBtn, _('Apply'), () => {
			const choice = choices[Number(nodeSel.value)];
			if (!choice || !choice.name) {
				fc.notifyError(_('No nodes parsed from this profile.'));
				return Promise.resolve();
			}
			const needProfileSwitch = choice.profileId && choice.profileId !== activeProfileId;
			let chain = Promise.resolve();
			if (needProfileSwitch) {
				fc.notifyOk(_('Switching to profile %s…').format(choice.sourceName || choice.profileId));
				chain = Promise.resolve(fc.run(fc.applyProfile, { id: choice.profileId }, 180000));
			}
			return chain
				.then(() => fc.run(fc.selectProxy, { group: '', name: choice.name }, 60000))
				.then((result) => {
					return Promise.resolve(fc.proxies()).then((res) => {
						update(res);
						if (result && result.pending)
							fc.notifyOk(_('Pre-selected: %s. It applies when the core starts.').format(choice.name));
						else if (!(res && res.running === false))
							fc.notifyOk(_('Node switched: %s').format(choice.name));
					}).then(() => refreshCatalog());
				});
		}))
	}, [ _('Apply') ]);

	paint();
	refreshCatalog();

	return {
		element: E('div', { 'class': 'flclash-node-picker' }, [
			E('div', { 'class': 'flclash-node-row' }, [ nodeSel, applyBtn ]),
			note
		]),
		update: update,
		refreshCatalog: refreshCatalog
	};
}

/* Tag option rows with layout classes ONLY — never move DOM nodes. The Vantage
 * theme relies on `.cbi-value > .cbi-value-title + .cbi-value-field` adjacency
 * to attach its own .vt-help folding buttons. */
function markFormRows(root) {
	const values = root.querySelectorAll('.cbi-value');
	for (const cv of values) {
		if (cv.classList.contains('flc-row'))
			continue;
		if (!cv.querySelector(':scope > .cbi-value-title'))
			continue;
		cv.classList.add('flc-row');
		if (cv.getAttribute('data-widget') === 'CBI.FlagValue' ||
			cv.querySelector(':scope > .cbi-value-field > .cbi-checkbox'))
			cv.classList.add('flc-switch-row');
	}
}

/* Insert a compact visual sub-group heading immediately before an outer
 * SectionValue block (or plain field) without touching LuCI's form tree. */
function insertGroupHeading(targetEl, text) {
	if (!targetEl || !targetEl.parentNode)
		return;
	if (targetEl.previousElementSibling && targetEl.previousElementSibling.classList.contains('flc-group-head'))
		return;
	const head = E('div', { 'class': 'flc-group-head' }, [
		E('span', { 'class': 'flc-group-bar' }),
		E('span', { 'class': 'flc-group-title' }, text)
	]);
	targetEl.parentNode.insertBefore(head, targetEl);
}

/* Given a field inside a SectionValue subsection, find the outer .cbi-value
 * wrapper of that SectionValue so headings attach to the whole group. */
function outerSectionContainer(innerEl) {
	if (!innerEl)
		return null;
	let cur = innerEl;
	while (cur && cur !== document.body) {
		if (cur.classList && cur.classList.contains('cbi-value') && cur.querySelector(':scope > .cbi-section'))
			return cur;
		cur = cur.parentElement;
	}
	return innerEl.closest('.cbi-value') || innerEl;
}

return view.extend({
	load: function () {
		return Promise.all([
			uci.load('flclash'),
			L.resolveDefault(fc.status(), {}),
			L.resolveDefault(fc.proxies(), { groups: [], nodes: [], running: false }),
			L.resolveDefault(network.getHostHints(), {})
		]);
	},

	render: function (data) {
		const status = data[1] || {};
		const proxies = data[2] || {};
		const hosts = data[3] || {};
		let m, s, o, ss, so, picker, secretBox, statusCard;
		let lastCoreAction = '', lastCoreToggleAt = 0;
		function applyCoreToggle(enabled) {
			/* Both the option callback and the DOM binding can fire for one
			 * click; coalesce only the same action, so a rapid off→on still
			 * reaches the core. */
			const action = enabled ? 'start' : 'stop';
			const now = Date.now();
			if (action === lastCoreAction && now - lastCoreToggleAt < 800)
				return;
			lastCoreAction = action;
			lastCoreToggleAt = now;
			Promise.resolve(fc.run(fc.setService, { action: action }, 30000))
				.catch((error) => fc.notifyError(error));
		}

		m = new form.Map('flclash', _('FlClash — Client Settings'),
			_('Proxy core, transparent takeover, IPv6/QUIC policy and split DNS. Changes are applied with Save & Apply.'));

		s = m.section(form.NamedSection, 'main', 'flclash');
		s.anonymous = true;
		s.tab('service', _('Service'));
		s.tab('dns', _('Split DNS'));
		s.tab('access', _('Access Control'));

		o = s.taboption('service', form.DummyValue, '_status_strip');
		const stripController = this;
		statusCard = createServiceStrip(stripController);
		statusCard.update(status);
		o.render = function () {
			return statusCard.element;
		};

		o = s.taboption('service', form.Flag, 'enabled', _('Enable proxy core'),
			_('Start the proxy core at boot. Turning it off keeps the WebUI backend running but stops the core.'));
		o.default = '0';
		o.rmempty = false;
		/* Apply the runtime action while toggling, not only on Save & Apply:
		 * procd keeps an unchanged core instance across a reload, so a staged
		 * `main.enabled=0` used to leave the old core running and the box
		 * checked again on the next page load. */
		o.onchange = function (ev) {
			applyCoreToggle(!!(ev && ev.target && ev.target.checked));
		};

		/* 紧跟内核开关的“启用代理”：打开即接管局域网流量，并把接管模式从 off
		 * 自动提升为 tproxy（仍可在下方“透明代理模式”改成 redirect/tun）；
		 * 关闭时把模式退回 off，nft 规则随状态机一起下线。
		 * 这是虚拟选项（UCI 里没有对应键），写入逻辑自己落到 proxy 段。
		 * 绝不写 main.enabled：内核开关是独立表单项，回写 1 会在 uci.save()
		 * 阶段覆盖用户刚关闭的内核状态。 */
		o = s.taboption('service', form.Flag, '_enable_proxy', _('Enable transparent proxying'),
			_('When enabled, LAN traffic is intercepted via TPROXY by default (changeable to redirect/tun below).'));
		o.default = '0';
		o.rmempty = false;
		o.cfgvalue = function () {
			return uci.get('flclash', 'proxy', 'enabled') === '1' ? '1' : '0';
		};
		o.write = function (section_id, value) {
			const on = (value === '1' || value === 'on' || value === 'true' || value === true);
			uci.set('flclash', 'proxy', 'enabled', on ? '1' : '0');
			if (on) {
				const mode = uci.get('flclash', 'proxy', 'mode');
				if (!mode || mode === 'off')
					uci.set('flclash', 'proxy', 'mode', 'tproxy');
			}
			else {
				uci.set('flclash', 'proxy', 'mode', 'off');
			}
		};

		/* Runtime-only control, deliberately a DummyValue: the selection lives
		 * in the core, not in UCI, so it must never be stageable for Save &
		 * Apply. It sits right below the on/off switch because that is where
		 * "the core is on, but which node is it using?" gets asked. */
		picker = manualNodePicker(proxies, this);
		o = s.taboption('service', form.DummyValue, '_manual_node', _('Manual node selection'));
		o.cfgvalue = function () {
			return picker.element;
		};

		secretBox = webuiSecretBox(this);
		o = s.taboption('service', form.DummyValue, '_webui_key', _('WebUI login key'),
			_('Key required by every WebUI client; rotating it signs out open sessions.'));
		o.cfgvalue = function () {
			return secretBox.element;
		};

		o = s.taboption('service', form.ListValue, 'mode', _('Routing mode'));
		o.value('rule', _('Rule'));
		o.value('global', _('Global'));
		o.value('direct', _('Direct'));
		o.default = 'rule';
		o.rmempty = false;

		o = s.taboption('service', form.ListValue, 'log_level', _('Log level'));
		for (const level of fc.MODES.log)
			o.value(level, level);
		o.default = 'warning';
		o.rmempty = false;

		o = s.taboption('service', form.Value, 'mixed_port', _('Mixed port'),
			_('Single HTTP/SOCKS port exposed to the LAN while the core is running.'));
		o.datatype = 'port';
		o.default = '7892';
		o.rmempty = false;

		/* 对照 homeproxy 的「Interrupt existing connections」：默认切换即断开。 */
		o = s.taboption('service', form.Flag, 'interrupt_connections', _('Interrupt connections on switch'),
			_('Enabled by default: closes open connections immediately after switching nodes or groups. When off, existing connections stay on their original node until closed naturally.'));
		o.default = '1';
		o.rmempty = false;

		/* 机场节点常用自签/伪装证书：全局跳过 TLS 校验。
		 * 未显式设置时，导入带 skip-cert-verify 的订阅会自动置 1。 */
		o = s.taboption('service', form.Flag, 'allow_insecure', _('Allow insecure connections'),
			_('Enable for nodes with self-signed or camouflaged certificates (skips TLS verification). Enabled automatically when imported nodes use skip-cert-verify.'));
		o.default = '0';
		o.rmempty = true;

		/* Proxy section: transparent takeover lives in its own UCI section,
		 * rendered inside this tab through a SectionValue. */
		o = s.taboption('service', form.SectionValue, '_proxy', form.NamedSection, 'proxy', 'flclash');
		ss = o.subsection;

		so = ss.option(form.ListValue, 'mode', _('Transparent proxy mode'),
			_('off disables interception; TPROXY is the default (TCP + UDP); REDIRECT is TCP-only compatibility mode; TUN is kernel-level.'));
		so.value('off', _('Off'));
		so.value('redirect', _('Redirect (TCP)'));
		so.value('tproxy', _('TPROXY (TCP + UDP)'));
		so.value('tun', _('TUN (virtual interface)'));
		so.default = 'tproxy';
		so.rmempty = false;
		so.write = function (section_id, value) {
			this.super('write', [ section_id, value ]);
			uci.set('flclash', 'proxy', 'enabled', value === 'off' ? '0' : '1');
			/* 透明代理模式与内核启停解耦：非 off 只表示允许接管，不代替用户
			 * 打开内核。main.enabled 仅由 'enabled' 表单项写入。 */
		};

		/* 对照 homeproxy 的 routing_port：把后端已支持的监听端口暴露给用户。 */
		so = ss.option(form.Value, 'tproxy_port', _('TProxy port'),
			_('Used only in TPROXY mode. Defaults to 7894; applies after Save & Apply.'));
		so.datatype = 'port';
		so.placeholder = '7894';
		so.rmempty = true;
		so.depends('mode', 'tproxy');

		so = ss.option(form.Value, 'redir_port', _('Redirect port'),
			_('Used only in Redirect mode. Defaults to 7893; applies after Save & Apply.'));
		so.datatype = 'port';
		so.placeholder = '7893';
		so.rmempty = true;
		so.depends('mode', 'redirect');

		so = ss.option(form.ListValue, 'ipv6', _('IPv6 policy'),
			_('off filters AAAA records at the DNS layer; direct leaves IPv6 traffic outside the takeover.'));
		so.value('proxy', _('Proxy'));
		so.value('off', _('Block / filter AAAA'));
		so.value('direct', _('Direct'));
		so.default = 'proxy';
		so.rmempty = false;
		so.write = function (section_id, value) {
			this.super('write', [ section_id, value ]);
			uci.set('flclash', 'proxy', 'filter_aaaa', value === 'off' ? '1' : '0');
		};

		so = ss.option(form.ListValue, 'quic', _('QUIC / UDP 443'));
		so.value('proxy', _('Proxy'));
		so.value('reject', _('Reject (force TCP fallback)'));
		so.value('bypass', _('Bypass'));
		so.default = 'proxy';
		so.rmempty = false;

		so = ss.option(form.ListValue, 'port_mode', _('Proxy port scope'),
			_('Everything outside the scope is left to normal routing, in both nft and the TUN route table.'));
		so.value('all', _('All ports'));
		so.value('common', _('Web only (80/443/8080/8443)'));
		so.value('custom', _('Custom list'));
		so.default = 'all';
		so.rmempty = false;

		so = ss.option(form.DynamicList, 'port_list', _('Custom proxy ports'),
			_('Only used when the scope is "Custom list".'));
		so.datatype = 'port';
		so.placeholder = '8080';
		so.depends('port_mode', 'custom');
		so.rmempty = true;

		so = ss.option(form.Flag, 'local_takeover', _('Take over router traffic'),
			_('Send the router’s own outbound TCP through the core.'));
		so.default = '1';
		so.rmempty = false;

		so = ss.option(form.Flag, 'auto_disable_offload', _('Disable hardware offload while active'),
			_('The fast path bypasses netfilter and makes REDIRECT fail for LAN TCP; the original value is restored on stop.'));
		so.default = '1';
		so.rmempty = false;

		/* ------------------------------------------------------- Split DNS */

		const psnStatus = E('div', { 'class': 'flclash-psn' },
			E('span', { 'class': 'label' }, _('Collecting data...')));
		o = s.taboption('dns', form.DummyValue, '_psn_status', _('Airport-provided proxy-server-nameserver'));
		o.render = function () {
			return E('div', { 'class': 'cbi-value' }, [
				E('label', { 'class': 'cbi-value-title' }, _('Airport-provided proxy-server-nameserver')),
				E('div', { 'class': 'cbi-value-field' }, [
					psnStatus,
					E('div', { 'class': 'cbi-value-description' },
						_('Airport-provided resolvers are isolated and queried directly (never proxied) only for current node domains. Uses the defaults below when not provided (or domestic DNS if empty).'))
				])
			]);
		};
		const renderPsn = (detail, urls, tone) => E('div', { 'class': 'flclash-psn' }, [
			E('div', { 'class': 'flclash-psn-head' }, [
				E('span', { 'class': 'label ' + (tone || '') }, detail)
			]),
			E('div', { 'class': 'flclash-psn-list' },
				urls.map((url) => E('code', { 'class': 'flclash-psn-url' }, url)))
		]);
		L.resolveDefault(fc.dnsEngine(), {}).then((res) => {
			const cfg = (res && res.settings) || {};
			const ap = cfg.airport_proxy_dns || [];
			const def = cfg.proxy_dns || [];
			if (ap.length) {
				dom.content(psnStatus, renderPsn(
					_('Airport-provided: %d detected, isolated direct queries').format(ap.length), ap, 'success'));
			} else if (def.length) {
				dom.content(psnStatus, renderPsn(
					_('Not provided by airport, defaults in use: %d').format(def.length), def, ''));
			} else {
				dom.content(psnStatus, E('div', { 'class': 'flclash-psn is-empty' },
					E('span', { 'class': 'flclash-psn-empty' }, _('Not provided (resolved directly via domestic DNS)'))));
			}
		}).catch(() => {
			dom.content(psnStatus, E('span', { 'class': 'flclash-psn-empty' }, _('DNS engine is not running')));
		});

		o = s.taboption('dns', form.SectionValue, '_dns_split', form.NamedSection, 'dns', 'flclash');
		ss = o.subsection;

		so = ss.option(form.Flag, 'split', _('Enable split DNS'),
			_('Domestic and private domains use domestic DNS; others use foreign DNS. Fake-IP is disabled and the core runs in Redir-Host mode.'));
		so.default = '1';
		so.rmempty = false;

		so = ss.option(form.DynamicList, 'domestic_dns', _('Domestic DNS servers'));
		so.placeholder = _('Enter an address and click + to add');
		so.validate = function (section_id, value) {
			return (!value || /^(https?|tls|quic):\/\/[^\s]+$/.test(value) || validPlainIp(value))
				? true : _('Expecting: %s').format(_('DNS server URL or IP'));
		};
		so.depends('split', '1');
		so.rmempty = true;

		so = ss.option(form.DynamicList, 'foreign_dns', _('Foreign DNS servers'));
		so.placeholder = _('Enter an address and click + to add');
		so.validate = function (section_id, value) {
			return (!value || /^(https?|tls|quic):\/\/[^\s]+$/.test(value) || validPlainIp(value))
				? true : _('Expecting: %s').format(_('DNS server URL or IP'));
		};
		so.depends('split', '1');
		so.rmempty = true;

		so = ss.option(form.DynamicList, 'bootstrap_dns', _('Bootstrap DNS (IP only)'));
		so.placeholder = _('Enter an IP address and click + to add');
		so.validate = function (section_id, value) {
			return (!value || validPlainIp(value))
				? true : _('Expecting: %s').format(_('plain IP address'));
		};
		so.depends('split', '1');
		so.rmempty = true;

		so = ss.option(form.DynamicList, 'proxy_dns', _('Default DNS for node domains (proxy-server-nameserver)'),
			_('Resolves node domains directly (not proxied) when the airport provides no resolver; uses domestic DNS when empty.'));
		so.placeholder = _('Enter an address and click + to add');
		so.validate = function (section_id, value) {
			return (!value || /^(https?|tls|quic):\/\/[^\s]+$/.test(value) || validPlainIp(value))
				? true : _('Expecting: %s').format(_('DNS server URL or IP'));
		};
		so.depends('split', '1');
		so.rmempty = true;

		/* ------------------------------------------------------- Access Control */

		o = s.taboption('access', form.SectionValue, '_acl', form.NamedSection, 'proxy', 'flclash');
		ss = o.subsection;

		so = ss.option(form.ListValue, 'acl_mode', _('LAN client mode'));
		so.value('all', _('All clients'));
		so.value('allow', _('Whitelist (only listed)'));
		so.value('block', _('Blacklist (listed bypass)'));
		so.default = 'all';
		so.rmempty = false;

		so = ss.option(form.DynamicList, 'acl_ip', _('Client IPv4 addresses / CIDRs'));
		so.datatype = V4_DATATYPE;
		so.placeholder = '192.168.1.50';
		if (fwtool && typeof fwtool.transformHostHints === 'function') {
			const choices = fwtool.transformHostHints('ipv4', hosts);
			for (const ch of choices[0])
				so.value(ch, choices[1][ch]);
		}
		so.depends('acl_mode', 'allow');
		so.depends('acl_mode', 'block');
		so.rmempty = true;

		so = ss.option(form.DynamicList, 'acl_ip6', _('Client IPv6 addresses / CIDRs'));
		so.datatype = V6_DATATYPE;
		if (fwtool && typeof fwtool.transformHostHints === 'function') {
			const choices6 = fwtool.transformHostHints('ipv6', hosts);
			for (const ch of choices6[0])
				so.value(ch, choices6[1][ch]);
		}
		so.depends('acl_mode', 'allow');
		so.depends('acl_mode', 'block');
		so.placeholder = 'fd00::2';
		so.rmempty = true;

		so = ss.option(form.DynamicList, 'acl_mac', _('Client MAC addresses'));
		so.placeholder = 'aa:bb:cc:dd:ee:ff';
		L.sortedKeys(hosts).forEach((mac) => {
			const h = hosts[mac] || {};
			const label = h.name || L.toArray(h.ipaddrs || h.ipv4)[0] || L.toArray(h.ip6addrs || h.ipv6)[0] || '?';
			so.value(mac, E([], [ mac, ' (', E('strong', {}, [ label ]), ')' ]));
		});
		so.validate = function (section_id, value) {
			if (!value)
				return true;
			return /^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$/.test(value)
				? true : _('Expecting: %s').format(_('valid MAC address'));
		};
		so.depends('acl_mode', 'allow');
		so.depends('acl_mode', 'block');
		so.rmempty = true;

		so = ss.option(form.DynamicList, 'bypass_cidr', _('Bypass destination IPv4 CIDRs'));
		so.datatype = V4_DATATYPE;
		so.placeholder = '10.10.0.0/16';
		so.rmempty = true;

		so = ss.option(form.DynamicList, 'bypass_cidr6', _('Bypass destination IPv6 CIDRs'));
		so.datatype = V6_DATATYPE;
		so.placeholder = 'fd00:1::/64';
		so.rmempty = true;

		so = ss.option(form.DynamicList, 'bypass_port', _('Bypass destination ports'));
		so.placeholder = '25';
		so.validate = function (section_id, value) {
			return validPortRange(value) ? true : _('Expecting: %s').format(_('valid port or port range'));
		};
		so.rmempty = true;

		/* WebUI exposure lives in its own UCI section. The fw4 input guard is
		 * re-rendered on uci.apply(), so Save stages the value and Save & Apply
		 * makes it effective without touching the LAN/loopback path. */
		o = s.taboption('access', form.SectionValue, '_webui', form.NamedSection, 'webui', 'flclash');
		ss = o.subsection;

		so = ss.option(form.Flag, 'enabled', _('Enable WebUI panel'),
			_('When disabled, port 9098 stops serving the WebUI (it remains a local control endpoint and LuCI is unaffected). Takes effect after Save & Apply.'));
		so.default = '1';
		so.rmempty = false;

		so = ss.option(form.Flag, 'wan_access', _('Allow WebUI access from WAN'),
			_('Disabled by default: the panel and API allow LAN clients only. Enable to allow WAN clients as well.'));
		so.default = '0';
		so.rmempty = false;
		so.depends('enabled', '1');

		return m.render().then((node) => {
			document.body.classList.add('flclash-client-active');
			markFormRows(node);

			/* Compact visual group headings: keep the flat LuCI option tree intact. */
			insertGroupHeading(node.querySelector('#cbi-flclash-main-mode'), _('Core settings'));
			insertGroupHeading(outerSectionContainer(node.querySelector('#cbi-flclash-proxy-mode')), _('Transparent proxy'));
			insertGroupHeading(outerSectionContainer(node.querySelector('#cbi-flclash-proxy-acl_mode')), _('LAN client access'));
			insertGroupHeading(outerSectionContainer(node.querySelector('#cbi-flclash-webui-enabled')), _('WebUI panel access'));

			/* `form.Flag` only stages `main.enabled`; without an explicit
			 * service action, Save & Apply left the old core instance running
			 * (procd keeps unchanged instances) and the checkbox looked checked
			 * again after a refresh. Start/stop immediately through the same
			 * rpcd call used by the status page, so the switch is authoritative
			 * and the page reflects the saved UCI value. */
			const bindCoreToggle = function (input) {
				if (!input)
					return;
				input.addEventListener('change', function () { applyCoreToggle(this.checked); });
			};
			let coreToggle = node.querySelector('input[name="enabled"]');
			if (!coreToggle) {
				const row = Array.from(node.querySelectorAll('.cbi-value')).find((item) =>
					item.textContent.includes(_('Enable proxy core')));
				if (row)
					coreToggle = row.querySelector('input[type="checkbox"]');
			}
			bindCoreToggle(coreToggle);
			const refresh = () => L.resolveDefault(fc.status(), {}).then((st) => {
				statusCard.update(st);
				secretBox.refresh();
				return L.resolveDefault(fc.proxies(), null).then((px) => {
					if (px && !px.error)
						picker.update(px);
					// Also refresh per-subscription sources so deleting a
					// subscription removes its nodes from this list promptly.
					return picker.refreshCatalog();
				});
			});
			poll.add(refresh, 5);
			refresh();
			/* LuCI keeps view instances alive after navigation: an
			 * unregistered poller keeps hitting rpcd forever, so every
			 * visit to this page added another 5 s timer. */
			const onLeave = () => stripController.cleanup();
			stripController.cleanup = function () {
				window.removeEventListener('hashchange', onLeave);
				document.body.classList.remove('flclash-client-active');
				if (typeof poll.remove === 'function')
					poll.remove(refresh);
				fc.cancelAllTasks();
			};
			window.addEventListener('hashchange', onLeave);
			/* The shared stylesheet is linked once per page; the wrapper keeps
			 * the link out of the form section markup. A trailing spacer keeps the
			 * last rows clear of LuCI's sticky Save & Apply bar on phones. */
			return E('div', { 'class': 'flclash-client' }, [
				E('link', { 'rel': 'stylesheet', 'href': L.env.flclashCssUrl || L.resource('flclash.css') }),
				node,
				E('div', { 'class': 'flc-bottom-spacer', 'aria-hidden': 'true' })
			]);
		});
	}
});
