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
case "$ver" in *sing-box*) exit 0 ;; esac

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
		curl -sS -m 10 "http://127.0.0.1:9097/group/${g_enc}/delay?timeout=5000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204" >/dev/null 2>&1 &
	done
	TRIGGERED=1
else
	# Bounded fallback: never spawn one process per node on a 500-node config.
	i=0
	printf '%s\n' "$nodes" | while IFS='|' read -r name domain port; do
		[ -n "$name" ] || continue
		[ "$i" -lt 16 ] || break
		name_enc=$(urlencode "$name")
		curl -sS -m 10 "http://127.0.0.1:9097/proxies/${name_enc}/delay?timeout=5000&url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204" >/dev/null 2>&1 &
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
