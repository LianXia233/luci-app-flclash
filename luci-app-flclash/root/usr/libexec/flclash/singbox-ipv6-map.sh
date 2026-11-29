#!/bin/sh
# Learn the reachable IPv6 endpoint of `ip-version: ipv6-prefer` proxies from
# the *running* mihomo core and rewrite the sing-box outbounds with it.
#
# Why: some providers publish A/AAAA only through their own private DoH.
# mihomo resolves them, but sing-box 1.12+ has no outbound domain_strategy and
# the router's system resolver often returns only the (blocked) IPv4 record.
# At core-switch time mihomo is still alive and its Clash API exposes the real
# socket address it dials, so harvest that address before mihomo is stopped.
set -eu
umask 077

IN="$1"
OUT="$2"
API="http://127.0.0.1:9097"
MAP="/var/run/flclash/singbox-node-ipv6.map"
SECRET="$(cat /etc/flclash/api.secret 2>/dev/null || true)"
PORT="$(awk '/^mixed-port:/{print $2; exit}' "$IN" 2>/dev/null)"
[ -n "${PORT:-}" ] || PORT=7892

grep -qE '^[[:space:]]*ip-version:[[:space:]]*"?ipv6' "$IN" 2>/dev/null || exit 0
# Only subscriptions that actually publish their own resolver participate.
# A profile without proxy-server-nameserver must never inherit another
# profile's learned addresses.
grep -q 'proxy-server-nameserver' "$IN" 2>/dev/null || exit 0
PID=$(awk '/"id": /{gsub(/[",]/,"",$2); id=$2} /"active": true/{print id; exit}' /etc/flclash/index.json 2>/dev/null)
[ -n "${PID:-}" ] || exit 0

domains="$(awk '/^  server:[[:space:]]/{v=$2; gsub(/"/,"",v); if (v !~ /^[0-9.]+$/ && v !~ /:/) print v}' "$IN" | sort -u)"

fetch() {
	[ -n "$SECRET" ] || return 1
	# Generate one long-lived proxied connection so mihomo records the real
	# peer address; a plain 204 finishes too fast for the poll loop below.
	(curl -s -x "127.0.0.1:$PORT" --limit-rate 20k -m 20 -o /dev/null \
		"https://speed.cloudflare.com/__down?bytes=2000000" >/dev/null 2>&1 &)
	i=0
	while [ "$i" -lt 12 ]; do
		v6="$(curl -s -m 1 -H "Authorization: Bearer $SECRET" "$API/connections" 2>/dev/null \
			| grep -o '"remoteDestination":"[0-9a-fA-F:]*"' | cut -d'"' -f4 | grep ':' | head -1 || true)"
		if [ -n "${v6:-}" ] && [ -n "${domains:-}" ]; then
			for d in $domains; do echo "$PID $d $v6"; done > "$MAP"
			cp "$MAP" /etc/flclash/singbox-node-ipv6.map 2>/dev/null || true
			return 0
		fi
		i=$((i + 1))
		sleep 1
	done
	return 1
}

if ! fetch; then
	[ -s "$MAP" ] || exit 0
fi

[ -s "$MAP" ] || exit 0
# The converter already rewrote only the outbounds whose Clash source opted
# into `ip-version: ipv6-prefer`; this helper only records the learned peer
# for the shell guard (and for the next conversion). Do not overwrite TWN/SGP-
# style nodes that did not ask for IPv6.
exit 0
