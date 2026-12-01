#!/bin/sh
# FlClash full-stack stop: backend (flclash-api/WebUI) + core + transparent
# proxy, clearing every proxy artifact. Called by the package prerm and by the
# WebUI "stop everything" action. Idempotent; guard prevents re-entry.
#
# After a stop the UCI proxy wish is cleared (flclash.proxy.enabled=0), so the
# next start does not silently re-arm the transparent proxy — re-enable it from
# LuCI/WebUI when needed.

GUARD=/tmp/flclash-stop-all.guard
RULES=/usr/libexec/flclash/proxy-rules.sh
# The guard is a re-entry lock. It must expire: a `kill -9` in the middle of
# a stop left the file behind and every later "stop everything" was a silent
# no-op (the caller saw exit 0 and believed the proxy was down).
GUARD_TTL=120

guard_age() {
	local now mtime
	now=$(date +%s 2>/dev/null) || return 1
	mtime=$(date -r "$GUARD" +%s 2>/dev/null) || return 1
	echo $((now - mtime))
}

if [ -f "$GUARD" ]; then
	age=$(guard_age) || age=$((GUARD_TTL + 1))
	if [ "$age" -lt "$GUARD_TTL" ] 2>/dev/null; then
		logger -t flclash-stopall "another stop-all is running (${age}s old); skipping"
		exit 0
	fi
	rm -f "$GUARD" 2>/dev/null
fi
touch "$GUARD" 2>/dev/null
trap 'rm -f "$GUARD"' EXIT HUP INT TERM

logger -t flclash-stopall "stopping full stack (backend + core + proxy)"

# 1) The unified service owns every instance; stop tears down live rules via
#    its stop_service hook.
/etc/init.d/flclash stop >/dev/null 2>&1

# 2) Belt and braces: clear the takeover wish, then remove everything the core
#    (TUN policy routes, Meta device, inet mihomo table) may have left behind.
uci -q set flclash.proxy.enabled='0'
uci -q set flclash.proxy.mode='off'
uci -q commit flclash 2>/dev/null
if [ -x "$RULES" ]; then
	"$RULES" stop  >/dev/null 2>&1
	"$RULES" purge >/dev/null 2>&1
fi

# 3) Sweep orphans. Only kill processes that belong to this plugin: mihomo and
#    sing-box may be owned by other proxy addons (Nikki, etc.).
for pid in /proc/[0-9]*; do
	comm=$(cat "$pid/comm" 2>/dev/null) || continue
	pidnum="${pid##*/}"
	case "$comm" in
		flclash-api|flclash-core-br*|flclash-core-bridge)
			kill "$pidnum" 2>/dev/null
			;;
		mihomo|sing-box)
			cmd=$(tr '\000' ' ' < "$pid/cmdline" 2>/dev/null)
			# 1.6 runs the official CLI core as `mihomo -d /etc/flclash -f ...`
			# (no IPC socket), so the ownership marker is the data dir — without
			# it "stop everything" left the core alive and still proxying.
			case "$cmd" in
				*flclash/core.sock*|*flclash-core.sock*|*flclash/singbox.json*|*"-d /etc/flclash"*) kill "$pidnum" 2>/dev/null ;;
			esac
			;;
	esac
done
sleep 1
for pid in /proc/[0-9]*; do
	comm=$(cat "$pid/comm" 2>/dev/null) || continue
	pidnum="${pid##*/}"
	case "$comm" in
		flclash-api|flclash-core-br*|flclash-core-bridge) kill -9 "$pidnum" 2>/dev/null ;;
		mihomo|sing-box)
			cmd=$(tr '\000' ' ' < "$pid/cmdline" 2>/dev/null)
			case "$cmd" in
				*flclash/core.sock*|*flclash-core.sock*|*flclash/singbox.json*|*"-d /etc/flclash"*) kill -9 "$pidnum" 2>/dev/null ;;
			esac
			;;
	esac
done

# 4) Reset the state so LuCI/WebUI show "stopped".
echo off > /tmp/flclash-proxy.state 2>/dev/null
rm -f /var/run/flclash/core.sock /var/run/flclash/singbox.json 2>/dev/null

logger -t flclash-stopall "full stack stopped; proxy state cleared"
exit 0
