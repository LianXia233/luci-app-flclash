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
PKG_VERSION:=1.6.3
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

# luci.mk's default install covers htdocs/ + root/; replicate it here so the
# extra static WebUI (www/flclash) ships in the same package.
define Package/$(PKG_NAME)/install
	$(INSTALL_DIR) $(1)/www
	$(CP) $(PKG_BUILD_DIR)/htdocs/* $(1)/www/
	$(INSTALL_DIR) $(1)/
	$(CP) $(PKG_BUILD_DIR)/root/* $(1)/
	$(INSTALL_DIR) $(1)/usr/lib/lua/luci/i18n
	[ ! -f $(PKG_BUILD_DIR)/lmo/flclash.zh-cn.lmo ] || \
		$(INSTALL_DATA) $(PKG_BUILD_DIR)/lmo/flclash.zh-cn.lmo \
			$(1)/usr/lib/lua/luci/i18n/flclash.zh-cn.lmo
	$(INSTALL_DIR) $(1)/www/flclash
	$(CP) $(CURDIR)/webui/* $(1)/www/flclash/
endef

# po2lmo converts po/zh_Hans into an .lmo embedded in the main package. CI
# also pre-builds the .lmo into root/usr/lib/lua/luci/i18n/ before staging,
# so a missing host tool here only means the SDK copy is skipped.
define Build/Compile
	# The HTML5 WebUI (webui/) is NOT under htdocs/ or root/, and luci.mk's
	# default install only stages those two trees — the packaged 1.6.2 apk
	# therefore shipped no /www/flclash at all and "Open WebUI" answered 404.
	# Mirror it into the build tree so every install path (default luci.mk and
	# the explicit rule below) carries it.
	$(INSTALL_DIR) $(PKG_BUILD_DIR)/root/www/flclash
	$(CP) $(CURDIR)/webui/. $(PKG_BUILD_DIR)/root/www/flclash/
	$(INSTALL_DIR) $(PKG_BUILD_DIR)/lmo
	po=""; \
	if [ -x "$(STAGING_DIR_HOST)/bin/po2lmo" ]; then \
		po="$(STAGING_DIR_HOST)/bin/po2lmo"; \
	elif command -v po2lmo >/dev/null 2>&1; then \
		po="$$(command -v po2lmo)"; \
	fi; \
	if [ -n "$$po" ]; then \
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
