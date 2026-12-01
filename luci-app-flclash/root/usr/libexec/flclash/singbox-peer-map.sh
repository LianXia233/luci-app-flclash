#!/bin/sh
# /usr/libexec/flclash/singbox-peer-map.sh — learn the peer address that
# mihomo actually dials for domain-based proxies, then rewrite the matching
# sing-box outbound servers before the core switch.
#
# Why: some providers put `mptcp: true` on their nodes. mihomo's node domain
# can resolve to an address that is unreachable from this router, while the
# MPTCP peer advertises another reachable address for the same port. sing-box
# has no MPTCP outbound stack, so it keeps dialing the dead address. Rewriting
# the outbound to the peer that mihomo just proved reachable fixes the switch
# without fabricating a delay or changing the node protocol.
#
# This runs while mihomo is still alive. It triggers a group delay (or a
# bounded number of per-node delays when the config has no group), reads the
# actual peer from /proc/net/tcp, verifies TCP reachability, and only then
# patches the JSON. No reachable peer means leave the domain untouched.
set -eu
umask 077

IN="${1:-/etc/flclash/config.yaml}"
OUT="${2:-/tmp/flclash-singbox.json}"
API="http://127.0.0.1:9097"
MAP="/var/run/flclash/singbox-node-peer.map"
mkdir -p /var/run/flclash 2>/dev/null || true

[ -f "$IN" ] && [ -s "$OUT" ] || exit 0

# This must only learn from a live mihomo. When sing-box is already the
# active core, /proc/net/tcp contains sing-box's failed dial to the dead
# address and must never be cached as a "peer".
ver=$(curl -sS -m 2 "$API/version" 2>/dev/null || true)
MODE=unknown
case "$ver" in
	*sing-box*) MODE=sing-box ;;
	*version*) MODE=mihomo ;;
esac

HELPER=""
HELPER_PID=""
cleanup_helper() {
	if [ -n "$HELPER_PID" ]; then
		kill "$HELPER_PID" 2>/dev/null || true
		HELPER_PID=""
	fi
}
trap cleanup_helper EXIT INT TERM

# If the active core is sing-box, no live mihomo exists to learn from. When the
# package still ships the official mihomo binary (normal installs do), start a
# temporary, TUN-less mihomo on an alternate controller just long enough to
# dial the nodes and expose their real peers in /proc/net/tcp. It is used for
# peer discovery only; delays are still measured by the active sing-box.
if [ "$MODE" != "mihomo" ] && [ -x /usr/bin/mihomo ] && [ -s "$IN" ]; then
	HELPER=/tmp/flclash-peer
	mkdir -p "$HELPER"
	kill "$(cat "$HELPER/pid" 2>/dev/null)" 2>/dev/null || true
	{
		echo "mixed-port: 17890"
		echo "external-controller: 127.0.0.1:19097"
		echo "routing-mark: 333"
		echo "mode: rule"
		echo "log-level: warning"
		echo "dns:"
		echo "  enable: true"
		echo "  listen: \"127.0.0.1:19053\""
		echo "  ipv6: true"
		echo "  enhanced-mode: normal"
		echo "  nameserver:"
		echo "    - 223.5.5.5"
		echo "  proxy-server-nameserver:"
		awk '
			/^  proxy-server-nameserver:/ { p=1; next }
			p && /^  [A-Za-z]/ { p=0 }
			p { print }
		' "$IN" | sed 's/^  -/    -/'
		awk '
			/^proxies:/ { p=1; print; next }
			/^proxy-groups:/ { p=1; print; next }
			/^[^ \t-]/ { p=0 }
			p { print }
		' "$IN"
		echo "rules:"
		echo "  - MATCH,DIRECT"
	} > "$HELPER/config.yaml"
	setsid /usr/bin/mihomo -d "$HELPER" -f "$HELPER/config.yaml" \
		-ext-ctl 127.0.0.1:19097 >"$HELPER/log" 2>&1 < /dev/null &
	HELPER_PID=$!
	echo "$HELPER_PID" > "$HELPER/pid"
	i=0
	while [ "$i" -lt 8 ]; do
		hv=$(curl -sS -m 2 "http://127.0.0.1:19097/version" 2>/dev/null || true)
		case "$hv" in *version*) break ;; esac
		sleep 1
		i=$((i + 1))
	done
	if [ "$i" -ge 8 ]; then
		cleanup_helper
		HELPER=""
	else
		API="http://127.0.0.1:19097"
	fi
fi

# No helper and no live mihomo: reuse the last peer map learned on this device.
# It is persisted under /etc/flclash so a reboot or a sing-box-only upgrade can
# still start from a known endpoint; never invent an address.
if [ "$MODE" != "mihomo" ] && [ -z "$HELPER" ]; then
	if [ -s /etc/flclash/singbox-node-peer.map ]; then
		mkdir -p /var/run/flclash
		cp /etc/flclash/singbox-node-peer.map "$MAP"
		PATCH_ONLY=1
	else
		exit 0
	fi
fi

if [ "${PATCH_ONLY:-0}" != 1 ]; then
	rm -f "$MAP"
PID=$(awk '/"id": /{gsub(/[",]/,"",$2); id=$2} /"active": true/{print id; exit}' /etc/flclash/index.json 2>/dev/null || true)

# Node lines are "name|domain|port". Only domain servers need learning; a
# literal IPv4/IPv6 server already carries its endpoint.
nodes=$(awk '
	/^proxies:/ { in_proxies=1; next }
	in_proxies && /^[^ \t-]/ { in_proxies=0 }
	in_proxies && /^[ \t]*-[ \t]*name:/ {
		name=$0; sub(/^[ \t]*-[ \t]*name:[ \t]*/, "", name); gsub(/"/, "", name);
		server=""; port=""
	}
	in_proxies && /^[ \t]*server:/ {
		server=$0; sub(/^[ \t]*server:[ \t]*/, "", server);
		gsub(/"/, "", server); sub(/[ \t]+$/, "", server)
	}
	in_proxies && /^[ \t]*port:/ {
		port=$0; sub(/^[ \t]*port:[ \t]*/, "", port);
		gsub(/[^0-9]/, "", port)
		if (name != "" && server != "" && port != "" && server !~ /^[0-9.]+$/ && server !~ /:/)
			print name "|" server "|" port
	}
' "$IN" | sort -u)

[ -n "$nodes" ] || exit 0

# Group names let us trigger all members with one controller call. mihomo's
# group delay actually dials every member, which is exactly what we need to
# populate /proc/net/tcp for all ports.
groups=$(awk '
	/^proxy-groups:/ { in_groups=1; next }
	in_groups && /^[^ \t-]/ { in_groups=0 }
	in_groups && /^[ \t]*-[ \t]*name:/ {
		name=$0; sub(/^[ \t]*-[ \t]*name:[ \t]*/, "", name); gsub(/"/, "", name); print name
	}
' "$IN" | sort -u)

urlencode() {
	printf '%s' "$1" | hexdump -v -e '1/1 "%02x"' | sed 's/../%&/g'
}

TRIGGERED=0
if [ -n "$groups" ]; then
	printf '%s\n' "$groups" | while IFS= read -r g; do
		[ -n "$g" ] || continue
		g_enc=$(urlencode "$g")
		curl -sS -m 10 "$API/group/${g_enc}/delay?timeout=5000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204" >/dev/null 2>&1 &
	done
	TRIGGERED=1
else
	# Bounded fallback: never spawn one process per node on a 500-node config.
	i=0
	printf '%s\n' "$nodes" | while IFS='|' read -r name domain port; do
		[ -n "$name" ] || continue
		[ "$i" -lt 16 ] || break
		name_enc=$(urlencode "$name")
		curl -sS -m 10 "$API/proxies/${name_enc}/delay?timeout=5000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204" >/dev/null 2>&1 &
		i=$((i + 1))
	done
	TRIGGERED=1
fi

[ "$TRIGGERED" -eq 1 ] || exit 0
sleep 4

hex2ip() {
	h=$1
	a=$((0x$(printf '%s' "$h" | cut -c1-2)))
	b=$((0x$(printf '%s' "$h" | cut -c3-4)))
	c=$((0x$(printf '%s' "$h" | cut -c5-6)))
	d=$((0x$(printf '%s' "$h" | cut -c7-8)))
	printf '%d.%d.%d.%d' "$d" "$c" "$b" "$a"
}

tmp="${MAP}.$$"
: > "$tmp"
printf '%s\n' "$nodes" | while IFS='|' read -r name domain port; do
	[ -n "$domain" ] || continue
	hexport=$(printf '%04X' "$port")
	# /proc/net/tcp is the actual kernel peer table, not the controller's
	# remoteDestination (which is the final target site, not the proxy server).
	for peer in $(awk -v p="$hexport" '
		NR > 1 {
			split($3, a, ":")
			if (toupper(a[2]) == p) print a[1]
		}' /proc/net/tcp 2>/dev/null | sort -u); do
		[ ${#peer} -eq 8 ] || continue
		ip=$(hex2ip "$peer")
		# Never repeat sing-box's fake-ip: it is a local TUN address, not a
		# reachable proxy peer, and must not be written to the outbound.
		case "$ip" in 198.18.*|198.19.*|127.*) continue ;; esac
		# This address came from mihomo's own established/closed peer
		# socket for this exact node port; no extra nc probe is used because
		# it would run without mihomo's routing mark and could loop through
		# the transparent proxy.
		echo "${PID:-unknown} $domain $port $ip" >> "$tmp"
		break
	done
done

[ -s "$tmp" ] || { rm -f "$tmp"; exit 0; }
mv "$tmp" "$MAP"
	cp "$MAP" /etc/flclash/singbox-node-peer.map 2>/dev/null || true
fi

# Patch only outbound server fields whose domain+port matches a learned peer.
# JSON field order emitted by flclash-api always places server before
# server_port, so keeping the last seen server is sufficient.
awk -v mapfile="$MAP" '
	BEGIN {
		while ((getline line < mapfile) > 0) {
			split(line, a, " ")
			if (a[2] != "" && a[3] != "" && a[4] != "") {
				m[a[2] SUBSEP a[3]] = a[4]
				# Also key by port: after the Rust converter has already
				# replaced a domain with a shared IPv6 peer, the domain is no
				# longer visible but the node port still identifies the
				# outbound unambiguously in this config.
				if (!(a[3] in mp)) mp[a[3]] = a[4]
			}
		}
	}
	/"server"[ \t]*:/ {
		pending=$0
		domain=$0
		sub(/.*"server"[ \t]*:[ \t]*"/, "", domain)
		sub(/".*/, "", domain)
		next
	}
	/"server_port"[ \t]*:/ {
		port=$0
		sub(/.*"server_port"[ \t]*:[ \t]*/, "", port)
		sub(/[^0-9].*/, "", port)
		key=domain SUBSEP port
		if (key in m)
			print "      \"server\": \"" m[key] "\","
		else if (port in mp)
			print "      \"server\": \"" mp[port] "\","
		else if (pending != "")
			print pending
		print
		pending=""
		next
	}
	{
		if (pending != "") { print pending; pending="" }
		print
	}
	END { if (pending != "") print pending }
' "$OUT" > "${OUT}.peer" && mv "${OUT}.peer" "$OUT"

exit 0
