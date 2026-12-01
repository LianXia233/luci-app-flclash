/*
 * FlClash — LuCI resource cache stamp.
 *
 * LuCI builds every view/module URL as `<path>.js?v=<env.resource_version>`.
 * That value comes from the luci.js script tag produced by luci-base and
 * changes only when luci-base itself is rebuilt, so a plugin upgrade leaves
 * the browser free to reuse the old FlClash view modules and stylesheet.
 *
 * This module is required first by every FlClash view (before flclash.js and
 * any other FlClash module). It appends the FlClash UI version to
 * `L.env.resource_version`; all later module loads in this page and in the
 * LuCI SPA carry it, and the versioned `flclash.css` link uses it too.
 *
 * Keep FLCLASH_UI_VERSION in sync with PKG_VERSION in the Makefile. CI checks
 * this pair so a release can never ship a stale stamp.
 */
'use strict';
'require baseclass';

var FLCLASH_UI_VERSION = '1.6.43';

(function () {
	if (typeof L === 'undefined' || !L || !L.env)
		return;
	var tag = 'flclash-' + FLCLASH_UI_VERSION;
	var cur = L.env.resource_version;
	if (typeof cur === 'string' && cur.length) {
		if (cur.indexOf(tag) === -1)
			L.env.resource_version = cur + '.' + tag;
	} else {
		L.env.resource_version = tag;
	}
	L.env.flclashCssUrl = L.resource('flclash.css') +
		(L.env.resource_version ? '?v=' + encodeURIComponent(L.env.resource_version) : '');
})();

return baseclass.extend({});
