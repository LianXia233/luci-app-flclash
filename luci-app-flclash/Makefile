# SPDX-License-Identifier: GPL-3.0-only
#
# FlClash for OpenWrt — single package delivery (2.0).
#
# ONE package ships the whole stack for BOTH package formats:
#   - OpenWrt 23.05 / 24.10 buildroot  -> .ipk (opkg)
#   - OpenWrt 25.x / ImmortalWrt       -> .apk (apk)
# The format is decided by the buildroot, not by this Makefile; the same
# luci.mk-based definition works for both.
#
# Binary policy (2.0):
#   * sing-box is NOT shipped. It is a dependency on the feed package
#     (`+sing-box`, >= 1.15.0-alpha13), so the core follows the firmware's own
#     build flags, ABI and upgrade path instead of a pinned release tarball.
#   * flclash-api is the only staged binary (Rust official SDK: rustup +
#     rust-std musl, rust-lld). CI builds it per arch; the SDK only
#     assembles/signs the package.
#   * Build/Compile below only turns po/zh_Hans/flclash.po into an .lmo when a
#     host po2lmo is available.

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-flclash
PKG_VERSION:=2.2.0
PKG_RELEASE:=1
PKG_MAINTAINER:=FlClash WebUI
PKG_LICENSE:=GPL-3.0-only
PKG_LICENSE_FILES:=LICENSE

LUCI_TITLE:=FlClash — sing-box transparent proxy (native LuCI app)
LUCI_DESCRIPTION:=\
	Native multi-view LuCI app (client / profiles / groups / advanced / status) \
	for the FlClash OpenWrt stack: the feed's sing-box core, Rust/Tokio REST+WS \
	bridge and native rules/DNS engine, Clash-to-sing-box converter, unified \
	procd service and fw4/nft takeover.
# fw4 data plane. `curl` is required at runtime: the rpcd object proxies the
# loopback REST API through it, and the traffic/log samplers stream with it.
# The Rust rules engine serializes convergence itself (`flock` via libc), so
# the old shell state machine dependency is gone. kmod-nft-nat/-tproxy/-tun are
# runtime requirements but deliberately NOT hard dependencies: they are pinned
# to the exact kernel ABI and a snapshot device may run a different revision.
# The engine probes/modprobes them on start and degrades the mode with a
# readable error instead of breaking install.
LUCI_DEPENDS:= \
	+sing-box \
	+luci-base \
	+rpcd \
	+rpcd-mod-ucode \
	+ucode \
	+ucode-mod-fs \
	+ucode-mod-uci \
	+curl \
	+ca-bundle \
	+firewall4 \
	+ip-full
# The core is a separate package: fail the install instead of booting into a
# plugin whose generated document the installed core cannot parse.
LUCI_EXTRA_DEPENDS:=sing-box (>=1.15.0_alpha13)

LUCI_PKGARCH:=$(ARCH_PACKAGES)

define Package/$(PKG_NAME)/conffiles
/etc/config/flclash
endef

include $(TOPDIR)/feeds/luci/luci.mk

# luci.mk's default install covers htdocs/ + root/ (the static WebUI lives
# under root/www/flclash, so both apk and ipk carry it).
define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)/www
	$(CP) $(PKG_BUILD_DIR)/htdocs/* $(1)/www/
	$(INSTALL_DIR) $(1)/
	$(CP) $(PKG_BUILD_DIR)/root/* $(1)/
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/i18n
	[ ! -f $(PKG_BUILD_DIR)/lmo/flclash.zh-cn.lmo ] || \
		$(INSTALL_DATA) $(PKG_BUILD_DIR)/lmo/flclash.zh-cn.lmo \
			$(1)/usr/lib/lua/luci/i18n/flclash.zh-cn.lmo
endef

# po2lmo converts po/zh_Hans into an .lmo embedded in the main package. CI
# also pre-builds the .lmo into root/usr/lib/lua/luci/i18n/ before staging,
# so a missing host tool here only means the SDK copy is skipped.
define Build/Compile
	# The HTML5 WebUI lives in root/www/flclash so luci.mk's default
	# htdocs/+root/ install ships it in every package format. (Until 1.6.4 it
	# sat outside both trees: the apk carried it only via an extra install rule
	# and the ipk shipped no /www/flclash at all.)
	$(INSTALL_DIR) $(PKG_BUILD_DIR)/lmo
	po=""; \
	if [ -x "$(STAGING_DIR_HOST)/bin/po2lmo" ]; then \
		po="$(STAGING_DIR_HOST)/bin/po2lmo"; \
	elif command -v po2lmo >/dev/null 2>&1; then \
		po="$$(command -v po2lmo)"; \
	fi; \
	if [ -n "$$po" ] && [ -f $(CURDIR)/po/zh_Hans/flclash.po ]; then \
		"$$po" $(CURDIR)/po/zh_Hans/flclash.po \
			$(PKG_BUILD_DIR)/lmo/flclash.zh-cn.lmo; \
	else \
		echo "po2lmo not available; shipping the CI-built .lmo from root/"; \
	fi
endef

define Package/$(PKG_NAME)/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	/etc/init.d/flclash enable 2>/dev/null
	# Run the idempotent defaults now instead of waiting for the next boot:
	# a fresh install must have /etc/config/flclash, the API secret and the
	# fw4 include in place before the service starts.
	if [ -x /etc/uci-defaults/luci-flclash ]; then
		/etc/uci-defaults/luci-flclash >/dev/null 2>&1
		rm -f /etc/uci-defaults/luci-flclash
	fi
	# Re-register the rpcd object and the menu cache after install/upgrade.
	rm -f /tmp/luci-indexcache.*
	/etc/init.d/rpcd reload 2>/dev/null
	# uhttpd 只发 ETag、没有 Cache-Control，浏览器按启发式长期复用；LuCI 给
	# <module>.js 拼的又是它自己的版本戳，本包升级不会改变。所以只能让 URL 变：
	#   a) 静态 WebUI 的 2 张样式表 + 全部 JS：替换 __FLCLASH_VER__ 占位符；
	#   b) LuCI 的 5 个视图模块：拷成带版本的文件名，并改写菜单 path；
	#   c) 第三张样式表 flclash.css：在版本化副本里给 link 追加 ?v=。
	# 缓存戳必须随「内容」变化，不能只跟包版本号：同版本号的重装/热修
	# （PKG_VERSION-rPKG_RELEASE 未变）也要让浏览器丢弃旧 JS/CSS。
	# 对 5 个视图模块 + flclash.css 做内容哈希，最稳妥。
	vdir=/www/luci-static/resources/view/flclash
	sum=$$(
		{
			for m in client profiles node advanced status; do
				[ -f "$$vdir/$$m.js" ] && cat "$$vdir/$$m.js"
			done
			[ -f /www/luci-static/resources/flclash/flclash.css ] && cat /www/luci-static/resources/flclash/flclash.css
		} 2>/dev/null | md5sum | cut -c1-8
	)
	[ -n "$$sum" ] || sum=0
	ver="$(PKG_VERSION)-r$(PKG_RELEASE)-$$sum"
	# LuCI 把模块名里的 '.' 当路径分隔符（a.b -> a/b），所以带点号的版本号会
	# 变成 client_1/6/31-r1.js 而 404；文件名/菜单路径统一用下划线版标签。
	tag=$$(echo "$$ver" | tr '.' '_')
	# LuCI 的 compat.js 把 FLCLASH_UI_VERSION 拼进 flclash.css 的 ?v=，
	# 同样替换成内容戳，否则样式表仍会命中旧缓存。
	cc=/www/luci-static/resources/flclash/compat.js
	[ -f "$$cc" ] && sed -i "s/FLCLASH_UI_VERSION = '[^']*'/FLCLASH_UI_VERSION = '$$tag'/" "$$cc"
	if [ -f /www/flclash/index.html ]; then
		sed -i "s/__FLCLASH_VER__/$$ver/g" /www/flclash/index.html
	fi
	vdir=/www/luci-static/resources/view/flclash
	if [ -d "$$vdir" ]; then
		for m in client profiles node advanced status; do
			[ -f "$$vdir/$$m.js" ] && cp "$$vdir/$$m.js" "$$vdir/$${m}_$$tag.js"
		done
		# busybox 的 find 没有 -delete，用 shell 循环清理旧版本副本
		for old in "$$vdir"/*_[0-9]*.js; do
			[ -f "$$old" ] || continue
			case "$$old" in *_"$$tag".js) continue ;; esac
			rm -f "$$old"
		done
		for f in "$$vdir"/*_"$$tag".js; do
			[ -f "$$f" ] && sed -i "s#L.resource('flclash.css')#L.resource('flclash.css') + '?v=$$ver'#g" "$$f"
		done
		mj=/usr/share/luci/menu.d/luci-app-flclash.json
		[ -f "$$mj" ] && sed -i -E "s#\"flclash/(client|profiles|node|advanced|status)\"#\"flclash/\1_$$tag\"#g" "$$mj"
	fi
	# apk upgrades run post-upgrade (this hook) without the old package's
	# pre-deinstall, so the previous flclash-api/core processes are still alive
	# and procd keeps unchanged instances running. A plain `start` therefore
	# left the old binary (and its version) in place; `restart` re-declares
	# every instance so the new binaries are actually used.
	[ -f /etc/config/flclash.apk-new ] && rm -f /etc/config/flclash.apk-new
	if [ -x /etc/init.d/flclash ]; then
		( /etc/init.d/flclash restart >/dev/null 2>&1 </dev/null & )
	fi
	exit 0
}
exit 0
endef

define Package/$(PKG_NAME)/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	# `stop`, NOT stop-all: stop-all clears the UCI proxy wish, so every
	# upgrade used to silently turn the transparent proxy off. User data
	# (/etc/flclash, /etc/config/flclash) is preserved here; a real purge is
	# only done by an explicit uninstall.
	/etc/init.d/flclash stop >/dev/null 2>&1
	# Sweep our own leftovers before the binaries disappear. The ownership
	# match is deliberate: mihomo/sing-box may belong to another proxy addon.
	for pid in /proc/[0-9]*; do
		comm=$$(cat "$$pid/comm" 2>/dev/null) || continue
		case "$$comm" in
			flclash-api|flclash-core-br*) kill "$${pid##*/}" 2>/dev/null ;;
			sing-box)
				cmd=$$(tr '\000' ' ' < "$$pid/cmdline" 2>/dev/null)
				case "$$cmd" in
					*flclash/core.sock*|*flclash-core.sock*|*flclash/singbox.json*|*"-d /etc/flclash"*)
						kill "$${pid##*/}" 2>/dev/null ;;
				esac
				;;
		esac
	done
	sleep 1
	[ -x /usr/libexec/flclash/proxy-rules.sh ] && /usr/libexec/flclash/proxy-rules.sh purge >/dev/null 2>&1
	# A firewall include that points at a file this package is about to remove
	# would make fw4 fail (or silently skip the guard) on the next boot.
	uci -q delete firewall.flclash >/dev/null 2>&1
	uci -q commit firewall >/dev/null 2>&1
	rm -f /etc/flclash/fw4-input.nft
	/etc/init.d/flclash disable >/dev/null 2>&1
	rm -rf /var/run/flclash /tmp/flclash-proxy.lock /tmp/flclash-jump.tokens
}
exit 0
endef

define Package/$(PKG_NAME)/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	# Runtime-only leftovers. User data (/etc/flclash, /etc/config/flclash) is
	# intentionally left for an explicit remove-data step on uninstall.
	uci -q delete firewall.flclash >/dev/null 2>&1
	uci -q commit firewall >/dev/null 2>&1
	rm -f /etc/flclash/fw4-input.nft
	rm -f /tmp/flclash-upgrade.resume /tmp/flclash-proxy.state /tmp/flclash-jump.tokens
	rm -rf /var/run/flclash /tmp/flclash-proxy.lock
}
exit 0
endef

# call BuildPackage - OpenWrt buildroot signature
