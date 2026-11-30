# SPDX-License-Identifier: GPL-3.0-only
#
# FlClash for OpenWrt — single package delivery (1.6+).
#
# ONE package ships the whole stack for BOTH package formats:
#   - OpenWrt 23.05 / 24.10 buildroot  -> .ipk (opkg)
#   - OpenWrt 25.x / ImmortalWrt       -> .apk (apk)
# The format is decided by the buildroot, not by this Makefile; the same
# luci.mk-based definition works for both.
#
# Binary policy (unchanged from 1.5.x):
#   mihomo / flclash-api are staged into root/usr/bin/ by CI:
#     * mihomo: official MetaCubeX/mihomo release binary
#       (amd64 `compatible` = GOAMD64=v1, arm64 = GOARM64=v8.0, static musl),
#       digest-verified against the GitHub release asset metadata.
#     * flclash-api: Rust official SDK (rustup + rust-std musl, rust-lld).
#   The OpenWrt SDK only assembles/signs the package; Build/Compile below only
#   turns po/zh_Hans/flclash.po into an .lmo when host po2lmo is available.
#
# flclash-core-bridge (the former FlClash IPC host) is no longer shipped: the
# official mihomo CLI core needs no IPC driver. Old installs migrate to
# core_mode=cli via uci-defaults.

include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-flclash
PKG_VERSION:=1.6.30
PKG_RELEASE:=1
PKG_MAINTAINER:=FlClash WebUI
PKG_LICENSE:=GPL-3.0-only
PKG_LICENSE_FILES:=LICENSE

LUCI_TITLE:=FlClash — official mihomo/sing-box transparent proxy (native LuCI app)
LUCI_DESCRIPTION:=\
	Native multi-view LuCI app (client / profiles / groups / advanced / status) \
	for the FlClash OpenWrt stack: official MetaCubeX mihomo core, Rust/Tokio \
	REST+WS bridge, sing-box converter, unified procd service and fw4 takeover.
# fw4 data plane. `curl` is required at runtime: the rpcd object proxies the
# loopback REST API through it, and the traffic/log samplers stream with it.
# `flock` serialises the proxy-rules state machine and the hotplug debounce.
# kmod-nft-nat/-tproxy/-tun are runtime requirements but deliberately NOT hard
# dependencies: they are pinned to the exact kernel ABI and a snapshot device
# may run a different revision. proxy-rules.sh probes/modprobes them on start
# and degrades the mode with a readable error instead of breaking install.
LUCI_DEPENDS:= \
	+luci-base \
	+rpcd \
	+rpcd-mod-ucode \
	+ucode \
	+ucode-mod-fs \
	+ucode-mod-uci \
	+curl \
	+flock \
	+ca-bundle \
	+firewall4 \
	+ip-full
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
	# uhttpd 对静态文件只发 ETag、没有 Cache-Control，浏览器按启发式长期复用，
	# 所以失效只能靠 URL 变化：
	#   1) 静态 WebUI 的 2 张样式表 + 全部 JS：把 __FLCLASH_VER__ 换成版本号；
	#   2) LuCI 视图模块：LuCI 给 <模块>.js 拼的是它自己的版本戳，本包升级不会变——
	#      于是把模块拷贝成带版本的文件名并改写菜单 path，模块 URL 随之变化；
	#   3) LuCI 的 flclash.css（第三张样式表）：在版本化副本里给 link 追加 ?v=。
	ver="$(PKG_VERSION)-r$(PKG_RELEASE)"; \
	sed -i "s/__FLCLASH_VER__/$$ver/g" $(1)/www/flclash/index.html; \
	vdir=$(1)/www/luci-static/resources/view/flclash; \
	for m in client profiles node advanced status; do \
		[ -f "$$vdir/$$m.js" ] && cp "$$vdir/$$m.js" "$$vdir/$${m}_$$ver.js"; \
	done; \
	for f in "$$vdir"/*_"$$ver".js; do \
		[ -f "$$f" ] && sed -i "s#L.resource('flclash.css')#L.resource('flclash.css') + '?v=$$ver'#g" "$$f"; \
	done; \
	sed -i -E "s#\"flclash/(client|profiles|node|advanced|status)\"#\"flclash/\1_$$ver\"#g" \
		$(1)/usr/share/luci/menu.d/luci-app-flclash.json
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
	# Re-register the rpcd object and the menu cache after install/upgrade.
	rm -f /tmp/luci-indexcache.*
	/etc/init.d/rpcd reload 2>/dev/null
	# LuCI 的模块 URL 只带 LuCI 自己的版本戳，uhttpd 又只发 ETag 而没有
	# Cache-Control，浏览器会按“距 Last-Modified 多久”做启发式缓存。包里文件的
	# mtime 是 1970，于是被判成永不过期。装完把 mtime 刷新到现在，浏览器就会
	# 带上 If-None-Match 重新校验，内容一变立刻拿到新 JS。
	for d in /www/luci-static/resources/view/flclash; do
		[ -d "$$d" ] && find "$$d" -type f -exec touch {} + 2>/dev/null
	done
	for f in /www/luci-static/resources/flclash.js /www/luci-static/resources/flclash.css; do
		[ -f "$$f" ] && touch "$$f" 2>/dev/null
	done
	if [ -d /www/flclash ]; then
		find /www/flclash -type f -exec touch {} + 2>/dev/null
	fi
	exit 0
}
exit 0
endef

define Package/$(PKG_NAME)/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] || {
	# Stop the whole stack and remove every proxy artifact before the binaries
	# disappear. User data (/etc/flclash, /etc/config/flclash) is preserved.
	[ -x /usr/libexec/flclash/stop-all.sh ] && /usr/libexec/flclash/stop-all.sh >/dev/null 2>&1
	/etc/init.d/flclash stop >/dev/null 2>&1
	/etc/init.d/flclash disable >/dev/null 2>&1
	rm -rf /var/run/flclash /tmp/flclash-proxy.lock /tmp/flclash-jump.tokens
}
exit 0
endef

# call BuildPackage - OpenWrt buildroot signature
