/*
 * FlClash — Profiles.
 *
 * Profiles are owned by flclash-api (index.json + profiles/*.yaml), so this
 * page is API-driven: import / update / apply / edit / delete all go through
 * the rpcd object, which validates and forwards to the loopback REST API.
 * Long operations answer with a task id and are awaited by the shared helper.
 */
'use strict';
'require view';
'require ui';
'require dom';
'require poll';
'require flclash.compat';
'require flclash as fc';

/* /profiles reports updatedAt as a human age ("6 分钟前"), not an epoch, so
 * fmtDate() would turn every subscription into "—". Accept both shapes: a
 * numeric value is formatted as a date, a string is shown verbatim. */
function updatedText(value) {
	const numeric = Number(value);
	if (isFinite(numeric) && numeric > 0)
		return fc.fmtDate(numeric);
	const s = String(value).trim();
	/* Localize backend Chinese human-age strings for non-Chinese UIs. */
	const m = s.match(/^(\d+)\s*(秒|分钟|分|小时|个小时|天|周|个月|月)前$/);
	if (m) {
		const n = Number(m[1]);
		const unit = m[2];
		if (unit === '秒')
			return _('%d sec ago').format(n);
		if (unit === '分钟' || unit === '分')
			return _('%d min ago').format(n);
		if (unit === '小时' || unit === '个小时')
			return _('%d hr ago').format(n);
		if (unit === '天')
			return _('%d days ago').format(n);
		if (unit === '周')
			return _('%d weeks ago').format(n);
		return _('%d months ago').format(n);
	}
	if (s === '刚刚')
		return _('Just now');
	return s;
}

/* A subscription URL embeds the access token in its path/query. The list
 * only needs to identify the host; the full value stays in the edit dialog,
 * so neither the text nor the tooltip leaks it. */
function maskedProfileUrl(value) {
	const raw = String(value || '').trim();
	if (!raw)
		return '';
	const parts = raw.match(/^([A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]+)(.*)$/);
	if (!parts)
		return '••••';
	return parts[1] + (parts[2] ? '/••••' : '');
}

function metaItems(profile) {
	const parts = [];
	if (profile.proxies != null)
		parts.push(_('%d nodes').format(profile.proxies));
	if (profile.rules != null)
		parts.push(_('%d rules').format(profile.rules));
	if (profile.expireDays > 0)
		parts.push(_('%d days left').format(profile.expireDays));
	if (profile.interval >= 60)
		parts.push(_('Auto update every %d min').format(Math.round(profile.interval / 60)));
	if (profile.updatedAt)
		parts.push(_('Updated: %s').format(updatedText(profile.updatedAt)));
	if (profile.singboxReady)
		parts.push(_('sing-box ready'));
	return parts;
}

function trafficBar(profile) {
	if (!(profile.total > 0))
		return E('div', { 'class': 'flp-traffic-empty' }, _('No traffic data'));
	const share = Math.max(0, Math.min(1, Number(profile.usedShare) || 0));
	return E('div', { 'class': 'flp-traffic' }, [
		E('div', { 'class': 'flp-traffic-track' }, [
			E('div', { 'class': 'flp-traffic-fill', 'style': 'width:' + (share * 100).toFixed(1) + '%' })
		]),
		E('small', { 'class': 'flp-traffic-text' }, _('%s / %s').format(fc.fmtBytes(profile.used), fc.fmtBytes(profile.total)))
	]);
}

return view.extend({
	load: function () {
		return L.resolveDefault(fc.profiles(), { profiles: [] });
	},

	render: function (data) {
		const state = {
			profiles: (data && data.profiles) || [],
			busy: false,
			error: (data && data.error) ? data : null
		};

		const listBox = E('div', { 'class': 'flp-list' });
		/* Kept as a node so paint() can refresh the count too: it was rendered
		 * once with the initial length and stayed stale after every refresh. */
		const countLabel = E('span', { 'class': 'flp-count' }, '');
		document.body.classList.add('flclash-profiles-active');

		const controller = this;
		const busyButtons = [];

		/* Backend failures use the shared fixed-position bubble: no inline
		 * banner reflow and no toast per 10 s poll. One bubble is updated in
		 * place until the API recovers or the user dismisses it. */
		let apiDismissed = false;
		function paintApiNotice(res) {
			state.error = (res && res.error) ? res : null;
			if (!state.error) {
				fc.closeBubble('flclash-api');
				apiDismissed = false;
				return;
			}
			if (apiDismissed)
				return;
			const down = state.error.api_down || /is not running/i.test(state.error.error || '');
			fc.showBubble(down
				? _('The control service is stopped. It is started automatically; if this persists, open the Status page and press "Restart service".')
				: _('The backend is busy or restarting. The list refreshes automatically.'), 'error', {
				key: 'flclash-api',
				title: _('Cannot reach flclash-api.'),
				timeout: 0,
				actions: [ {
					label: _('Retry'),
					cls: '',
					click: (handle) => { handle.close(); apiDismissed = false; return refresh(); }
				} ],
				onClose: () => { apiDismissed = true; }
			});
		}

		/* 顶部切换配置：下拉只负责选择，点“应用”才真正切换，符合 LuCI
		 * “改动靠保存/应用提交”的约定（这里是一个显式的动作按钮）。 */
		let activeDirty = false;
		const activeSelect = E('select', {
			'class': 'cbi-input-select flp-active-select',
			'aria-label': _('Active profile'),
			'change': () => { activeDirty = true; }
		});
		const activeApplyBtn = actionButton(_('Apply'), 'cbi-button-action flp-active-apply', () => {
			const id = activeSelect.value;
			if (!id)
				return Promise.resolve(fc.notifyError(_('Select a profile first.')));
			const profile = state.profiles.find((p) => p.id === id);
			if (profile && profile.active)
				return Promise.resolve(fc.notifyOk(_('This profile is already running.')));
			return runAction(() => fc.run(fc.applyProfile, { id: id }, 180000), _('Profile applied.'))
				.then(() => { activeDirty = false; });
		});

		function paintActive() {
			const previous = activeSelect.value;
			const options = [ E('option', { 'value': '' }, _('— none —')) ];
			for (const profile of state.profiles) {
				options.push(E('option', { 'value': profile.id },
					(profile.name || profile.id) + (profile.active ? '  ✓' : '')));
			}
			dom.content(activeSelect, options);
			const stillExists = (v) => v !== '' && state.profiles.some((p) => String(p.id) === String(v));
			if (activeDirty && stillExists(previous))
				activeSelect.value = previous;
			else {
				const current = state.profiles.find((p) => p.active);
				activeSelect.value = current ? current.id : '';
			}
		}

		function setBusyButtons(busy) {
			for (const btn of busyButtons) {
				if (!btn.isConnected)
					continue;
				btn.disabled = busy;
				dom.content(btn, busy ? _('Working…') : btn._label);
			}
		}

		function runAction(fn, okMessage, recheck) {
			if (state.busy)
				return Promise.resolve();
			state.busy = true;
			paint();
			setBusyButtons(true);

			/* Re-read the list after the action settles. Imports also get a
			 * second pass after a short pause: the task is reported done as
			 * soon as the API returns, and a slow write of the profile index
			 * could otherwise leave the freshly imported entry invisible until
			 * the user pressed Refresh by hand. */
			const settled = () => recheck
				? refresh().then(() => new Promise((resolve) => {
					window.setTimeout(resolve, 800);
				})).then(refresh)
				: refresh();

			return Promise.resolve(fn()).then(() => {
				if (okMessage)
					fc.notifyOk(okMessage);
				return settled();
			}).catch((error) => {
				/* A stopped backend already has the persistent API bubble. */
				if (!/is not running|api_down/i.test((error && error.message) || String(error)))
					fc.notifyError(error);
				return refresh();
			}).finally(() => {
				state.busy = false;
				paint();
				setBusyButtons(false);
			});
		}

		function button(label, style) {
			const btn = E('button', {
				'type': 'button',
				'class': 'btn cbi-button ' + (style || ''),
				'disabled': state.busy ? 'disabled' : null,
				'click': ui.createHandlerFn(controller, (ev) => {
					ev.preventDefault();
					return ev.currentTarget._handler();
				})
			}, [ state.busy ? _('Working…') : label ]);
			btn._label = label;
			return btn;
		}

		function actionButton(label, style, handler) {
			const btn = button(label, style);
			btn._handler = handler;
			busyButtons.push(btn);
			return btn;
		}

		let lastPaintSig = null;
		function paint() {
			/* The 10 s poll must not replace a button the user is clicking. */
			const sig = JSON.stringify([ state.busy, state.profiles.map((p) => [
				p.id, p.name, p.active, p.type, p.url, p.updatedAt, p.expireDays,
				p.proxies, p.groups, p.rules, p.interval, p.singboxReady,
				p.used, p.total, p.usedShare, p.lastError
			]) ]);
			if (sig === lastPaintSig)
				return;
			lastPaintSig = sig;
			const cards = [];
			for (const profile of state.profiles) {
				const active = !!profile.active;
				const meta = metaItems(profile);
				const actions = [
					profile.type !== 'local' ? actionButton(_('Update'), '', () =>
						runAction(() => fc.run(fc.updateProfile, { id: profile.id }, 180000))) : null,
					!active ? actionButton(_('Apply'), 'cbi-button-positive', () =>
						runAction(() => fc.run(fc.applyProfile, { id: profile.id }, 180000), _('Profile applied.'))) : null,
					actionButton(_('Edit'), '', () => openEdit(profile)),
					actionButton(_('YAML'), '', () => openRaw(profile)),
					actionButton(_('Delete'), 'cbi-button-negative flp-del-btn', () => confirmDelete(profile))
				].filter(Boolean);

				cards.push(E('article', {
					'class': 'flp-card' + (active ? ' is-active' : ''),
					'data-profile-id': profile.id
				}, [
					E('div', { 'class': 'flp-card-head' }, [
						E('div', { 'class': 'flp-title-wrap' }, [
							E('strong', { 'class': 'flp-name' }, profile.name || profile.id),
							active ? E('span', { 'class': 'label success flp-inuse' }, _('In use')) : ''
						]),
						E('div', { 'class': 'flp-card-actions' }, actions)
					]),
					E('div', { 'class': 'flp-card-info' }, [
						E('div', { 'class': 'flp-info-block flp-source-block' }, [
							E('span', { 'class': 'flp-info-k' }, _('Source')),
							E('div', { 'class': 'flp-source-line' }, [
								E('span', { 'class': 'label flp-type-label' }, profile.type === 'local' ? _('Local') : _('Subscription')),
								profile.url ? E('small', { 'class': 'flp-url' }, maskedProfileUrl(profile.url)) : ''
							])
						]),
						E('div', { 'class': 'flp-info-block flp-traffic-block' }, [
							E('span', { 'class': 'flp-info-k' }, _('Traffic')),
							trafficBar(profile)
						]),
						E('div', { 'class': 'flp-info-block flp-meta-block' }, [
							E('span', { 'class': 'flp-info-k' }, _('Details')),
							E('div', { 'class': 'flp-meta-list' },
								meta.length ? meta.map((item) => E('span', { 'class': 'flp-meta-item' }, item))
									: [ E('span', { 'class': 'flp-meta-item' }, '—') ])
						])
					]),
					profile.lastError
						? E('div', {
							'class': 'alert-message warning flclash-profile-error flp-error',
							'title': profile.lastError,
							'role': 'alert'
						}, _('Last update failed: %s').format(profile.lastError))
						: null
				]));
			}
			dom.content(listBox, cards.length ? cards : [
				E('div', { 'class': 'flp-card flp-empty-card' },
					_('No profiles yet. Import a subscription URL or paste share links.'))
			]);
			dom.content(countLabel, _('%d profiles').format(state.profiles.length));
			paintActive();
		}

		function refresh() {
			return Promise.resolve(fc.profiles()).then((res) => {
				if (res && res.error) {
					paintApiNotice(res);
					return;
				}
				paintApiNotice(null);
				state.profiles = (res && res.profiles) || [];
				paint();
			}).catch((error) => {
				paintApiNotice({ error: (error && error.message) || String(error) });
			});
		}

		function formField(label, control) {
			/* LuCI's default .cbi-value-title is floated; without a field
			 * wrapper the next label is pulled onto the same row as the
			 * previous input. Keep every bubble field in its own block. */
			return E('div', { 'class': 'flclash-field' }, [
				E('label', { 'class': 'flclash-field-label' }, label),
				control
			]);
		}

		/* Lightweight form inside a bubble instead of ui.showModal(): the rest
		 * of the page stays visible and clickable while the form is open. */
		function bubbleForm(title, content, actions, key) {
			let handle;
			handle = fc.showBubble(null, 'info', {
				key: key,
				title: title,
				timeout: 0,
				content: content,
				actions: actions.map((action) => ({
					label: action.label,
					cls: action.cls || '',
					click: () => {
						const res = action.click ? action.click(handle) : undefined;
						if (res !== false && !action.keepOpen && handle)
							handle.close();
					}
				}))
			});
			return handle;
		}

		/* Clash clients register clash://install-config?url=... as a one-click
		 * subscription link. Extract the real URL before the scheme check, or
		 * the link would be treated as a local profile and fail conversion. */
		function unwrapInstallLink(value) {
			const raw = (value || '').trim();
			if (!/^clash:\/\/install-config/i.test(raw))
				return raw;
			const query = raw.indexOf('?') >= 0 ? raw.slice(raw.indexOf('?') + 1).split('#')[0] : '';
			for (const part of query.split('&')) {
				const eq = part.indexOf('=');
				if (eq < 0)
					continue;
				let key = part.slice(0, eq);
				try { key = decodeURIComponent(key); } catch (e) { /* keep raw */ }
				if (key !== 'url')
					continue;
				let inner = part.slice(eq + 1);
				try { inner = decodeURIComponent(inner); } catch (e) { /* keep raw */ }
				if (inner)
					return inner.trim();
			}
			return raw;
		}

		function importRequest(url, userAgent) {
			const scheme = url.toLowerCase();
			/* The API's URL importer accepts http(s) subscriptions only;
			 * share links are converted by the local-import path. */
			if (scheme.startsWith('http://') || scheme.startsWith('https://'))
				return fc.run(fc.importProfile, { url: url, user_agent: userAgent }, 240000);
			return fc.run(fc.importLocalProfile, { name: 'share', text: url }, 240000);
		}

		function openImport() {
			const urlInput = E('input', { 'class': 'cbi-input-text flclash-field-input', 'placeholder': 'https://… or ss:// vmess:// trojan:// hysteria2:// …' });
			const uaInput = E('input', { 'class': 'cbi-input-text flclash-field-input', 'placeholder': 'clash.meta/v1.19.0' });
			bubbleForm(_('Import profile'), [
				E('div', { 'class': 'flclash-import-form' }, [
					formField(_('Subscription URL or share link'), urlInput),
					formField(_('User-Agent (optional)'), uaInput)
				]),
				E('p', { 'class': 'cbi-section-descr' }, _('The native sing-box config is generated on import; the core can stay stopped.'))
			], [
				{ label: _('Cancel') },
				{ label: _('Import'), cls: 'cbi-button-positive', click: () => {
					const url = unwrapInstallLink(urlInput.value);
					if (!url) {
						fc.notifyError(_('Enter a subscription URL or share link first.'));
						return false;
					}
					return runAction(() => importRequest(url, uaInput.value.trim()),
						_('Profile imported.'), true);
				} }
			], 'profile-import');
		}

		function openImportLocal() {
			const nameInput = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%', 'placeholder': 'local.yaml' });
			const textArea = E('textarea', { 'class': 'cbi-input-textarea', 'rows': 14, 'style': 'width:100%;font-family:monospace', 'placeholder': 'Clash YAML or share links, one per line' });
			const fileInput = E('input', {
				'type': 'file',
				'class': 'cbi-input-file',
				'accept': '.yaml,.yml,.json,.txt,.conf,.ini,text/plain,application/json,application/x-yaml'
			});
			const fileNote = E('small', { 'class': 'cbi-section-descr' },
				_('Pick a Clash/mihomo YAML, a sing-box JSON or a node-link list. The file is read in the browser; only its text is imported.'));

			/* Local import means "a file on this computer": typing a huge YAML
			 * into the textarea is not practical. Reading it here (FileReader)
			 * keeps the API contract unchanged — the backend still receives
			 * plain text, no multipart upload path and no temp file. */
			function loadFile(file) {
				if (!file)
					return;
				if (file.size > 8 * 1024 * 1024) {
					fc.notifyError(_('The selected file is larger than 8 MiB.'));
					fileInput.value = '';
					return;
				}
				const reader = new FileReader();
				reader.onload = () => {
					textArea.value = String(reader.result || '');
					if (!nameInput.value.trim() && file.name)
						nameInput.value = file.name;
					dom.content(fileNote, _('Loaded %s (%s).').format(file.name || '', fc.fmtBytes(file.size)));
				};
				reader.onerror = () => fc.notifyError(_('Failed to read the selected file.'));
				reader.readAsText(file);
			}

			fileInput.addEventListener('change', () => loadFile(fileInput.files && fileInput.files[0]));
			textArea.addEventListener('dragover', (ev) => ev.preventDefault());
			textArea.addEventListener('drop', (ev) => {
				ev.preventDefault();
				loadFile(ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0]);
			});

			bubbleForm(_('Import local profile'), [
				E('div', { 'class': 'flclash-import-form' }, [
					formField(_('Name'), nameInput),
					formField(_('Choose a local file'), fileInput),
					fileNote,
					formField(_('Content'), textArea)
				]),
				E('p', { 'class': 'cbi-section-descr' }, _('The native sing-box config is generated on import; the core can stay stopped.'))
			], [
				{ label: _('Cancel') },
				{ label: _('Save'), cls: 'cbi-button-positive', click: () => {
					const text = textArea.value;
					if (!text.trim()) {
						fc.notifyError(_('Pick a file or paste the profile content first.'));
						return false;
					}
					return runAction(() => fc.run(fc.importLocalProfile, { name: nameInput.value.trim() || 'local', text: text }, 240000),
						_('Local profile saved.'));
				} }
			], 'profile-import-local');
		}

		function openEdit(profile) {
			const nameInput = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%', 'value': profile.name || '' });
			const urlInput = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%', 'value': profile.url || '' });
			const uaInput = E('input', { 'class': 'cbi-input-text', 'style': 'width:100%', 'value': profile.userAgent || '' });
			const timeoutInput = E('input', { 'class': 'cbi-input-text flclash-field-input', 'type': 'number', 'min': 5, 'max': 300, 'value': profile.timeout || 45 });
			const retryInput = E('input', { 'class': 'cbi-input-text flclash-field-input', 'type': 'number', 'min': 0, 'max': 5, 'value': profile.retry || 0 });
			const intervalInput = E('input', { 'class': 'cbi-input-text flclash-field-input', 'type': 'number', 'min': 0, 'value': Math.round((profile.interval || 0) / 60) });
			bubbleForm(_('Edit profile'), [
				E('div', { 'class': 'flclash-import-form' }, [
					formField(_('Name'), nameInput),
					formField(_('Subscription URL'), urlInput),
					formField(_('User-Agent'), uaInput),
					formField(_('Download timeout (s)'), timeoutInput),
					formField(_('Retries'), retryInput),
					formField(_('Auto update (minutes, 0 = off)'), intervalInput)
				])
			], [
				{ label: _('Cancel') },
				{ label: _('Save'), cls: 'cbi-button-positive', click: () =>
					runAction(() => fc.run(fc.patchProfile, {
						id: profile.id,
						patch: {
							name: nameInput.value.trim(),
							url: urlInput.value.trim(),
							userAgent: uaInput.value.trim(),
							timeout: Number(timeoutInput.value) || 45,
							retry: Number(retryInput.value) || 0,
							interval: Math.max(0, Number(intervalInput.value) || 0) * 60
						}
					}), _('Profile updated.')) }
			], 'profile-edit:' + profile.id);
		}

		function openRaw(profile) {
			const area = E('textarea', { 'class': 'cbi-input-textarea', 'rows': 20, 'style': 'width:100%;font-family:monospace' }, _('Loading…'));
			const result = E('div', { 'class': 'cbi-section-descr' });
			L.resolveDefault(fc.profileRaw({ id: profile.id }), { text: '' }).then((res) => {
				area.value = (res && res.text) || '';
			});
			bubbleForm(_('Edit YAML — %s').format(profile.name || profile.id), [
				area,
				result
			], [
				{ label: _('Close') },
				{ label: _('Validate'), keepOpen: true, click: () => {
					const text = area.value;
					L.resolveDefault(fc.validateConfig({ text: text }), {}).then((res) => {
						const base = (res && res.base) || {};
						dom.content(result, E('div', {}, [
							E('strong', {}, base.ok ? _('Validation passed.') : _('Validation failed.')),
							(base.errors && base.errors.length) ? E('ul', {}, base.errors.map((e) => E('li', {}, e))) : ''
						]));
					});
				} },
				{ label: _('Save & Apply'), cls: 'cbi-button-positive', click: () =>
					runAction(() => fc.run(fc.saveProfileRaw, { id: profile.id, text: area.value }, 240000),
						_('Profile saved.')) }
			], 'profile-raw:' + profile.id);
		}

		function confirmDelete(profile) {
			return fc.confirmBubble(_('Delete profile'),
				_('Delete “%s”? The file is removed from the device.').format(profile.name || profile.id), {
					key: 'profile-delete:' + profile.id,
					danger: true,
					cancelLabel: _('Cancel'),
					confirmLabel: _('Delete')
				}).then((ok) => {
				if (ok)
					return runAction(() => fc.run(fc.deleteProfile, { id: profile.id }), _('Profile deleted.'));
			});
		}

		const toolbar = E('div', { 'class': 'flp-toolbar' }, [
			E('div', { 'class': 'flp-toolbar-btns' }, [
				E('button', { 'type': 'button',
					'class': 'btn cbi-button cbi-button-action', 'click': ui.createHandlerFn(this, openImport) }, _('Import subscription')),
				E('button', { 'type': 'button',
					'class': 'btn cbi-button', 'click': ui.createHandlerFn(this, openImportLocal) }, _('Import local')),
				E('button', {
					'type': 'button',
					'class': 'btn cbi-button',
					'click': ui.createHandlerFn(this, () => runAction(() => fc.run(fc.updateAllProfiles, {}, 300000), _('All subscriptions updated.')))
				}, _('Update all')),
				E('button', { 'type': 'button',
					'class': 'btn cbi-button', 'click': ui.createHandlerFn(this, () => refresh()) }, _('Refresh'))
			]),
			countLabel
		]);

		paint();
		paintApiNotice(state.error);
		poll.add(refresh, 10);

		/* LuCI keeps view instances alive after navigation, so a poller that
		 * is never removed keeps hitting rpcd forever: every visit added one
		 * more timer. Unregister on navigation like status.js does. */
		const onLeave = () => controller.cleanup();
		controller.cleanup = function () {
			window.removeEventListener('hashchange', onLeave);
			document.body.classList.remove('flclash-profiles-active');
			fc.closeBubble();
			if (typeof poll.remove === 'function')
				poll.remove(refresh);
			fc.cancelAllTasks();
		};
		window.addEventListener('hashchange', onLeave);

		return E('div', { 'class': 'flclash-profiles' }, [
			E('link', { 'rel': 'stylesheet', 'href': L.env.flclashCssUrl || L.resource('flclash.css') }),
			E('h2', {}, _('FlClash — Profiles')),
			E('div', { 'class': 'cbi-map-descr' },
				_('Imports are normalised to Clash YAML once; the native sing-box JSON is regenerated from the active profile on every apply.')),
			E('div', { 'class': 'flp-active-card' }, [
				E('span', { 'class': 'flp-active-label' }, _('Active profile')),
				activeSelect,
				activeApplyBtn
			]),
			toolbar,
			listBox,
			E('div', { 'class': 'flc-bottom-spacer', 'aria-hidden': 'true' })
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
});
