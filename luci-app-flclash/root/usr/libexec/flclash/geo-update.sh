#!/bin/sh
# /usr/libexec/flclash/geo-update.sh — install sing-box binary rule-sets.
#
# Usage: geo-update.sh [sing-box]
#
# mihomo reads GeoIP.dat/GeoSite.dat; sing-box reads its own .srs files. The
# converter references /etc/flclash/{geoip-cn.srs,geosite-cn.srs} for
# GEOSITE,cn / GEOIP,CN rules. This script downloads both from jsDelivr
# (optionally behind flclash.update.mirror), validates each file with
# `sing-box rule-set match`, and replaces the previous copy atomically so a
# failed download can never leave a truncated rule-set behind.
set -u

CORE="${1:-sing-box}"
DEST_DIR=${GEO_DIR:-/etc/flclash}
LOG=/tmp/flclash-geo.log
STATE=/tmp/flclash-geo.state
SB=${SING_BOX:-/usr/bin/sing-box}

# 规则集来源：jsDelivr 的 GitHub 加速节点优先，其次 ghfast/gh-proxy 代理的
# raw.githubusercontent.com，最后才是 jsDelivr 主站。设备在国内时主站经常
# 超时，前两个节点由 CDN 就近回源，通常几秒内完成。可用
# `uci set flclash.update.geo_mirror=<前缀>` 换成自建镜像（前缀拼在完整 URL 前）。
GEOIP_JS='SagerNet/sing-geoip@rule-set/geoip-cn.srs'
GEOSITE_JS='SagerNet/sing-geosite@rule-set-unstable/geosite-cn.srs'
GEOIP_RAW='SagerNet/sing-geoip/rule-set/geoip-cn.srs'
GEOSITE_RAW='SagerNet/sing-geosite/rule-set-unstable/geosite-cn.srs'

umask 077

say() {
	printf '%s %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" | tee -a "$LOG"
}

fail() {
	say "[geo] FAILED: $1" >&2
	echo failed > "$STATE"
	exit 1
}

case "$CORE" in
	sing-box) ;;
	*) fail "unsupported core: $CORE (expected sing-box)" ;;
esac

# One updater at a time: two runs would race on the same temporary names and
# on the final rename. mkdir is atomic on every OpenWrt filesystem.
LOCK=/tmp/flclash-geo.lock
if ! mkdir "$LOCK" 2>/dev/null; then
	oldpid=$(cat "$LOCK/pid" 2>/dev/null)
	if [ -n "$oldpid" ] && kill -0 "$oldpid" 2>/dev/null; then
		say "[geo] another update is already running (pid $oldpid)" >&2
		exit 3
	fi
	rm -rf "$LOCK"
	mkdir "$LOCK" 2>/dev/null || fail "cannot acquire update lock"
fi
echo $$ > "$LOCK/pid"
trap 'rm -rf "$LOCK"' EXIT INT TERM
: > "$LOG"
echo running > "$STATE"

mkdir -p "$DEST_DIR" || fail "cannot create $DEST_DIR"
chmod 0700 "$DEST_DIR" 2>/dev/null

# 镜像覆盖：`flclash.update.geo_mirror` 若配置成 http(s) 前缀，会优先拼在
# 每个候选 URL 前（与内核更新共用同一套自建镜像习惯）。
GEO_MIRROR=$(uci -q get flclash.update.geo_mirror 2>/dev/null)
case "$GEO_MIRROR" in
	http://*|https://*) ;;
	*) GEO_MIRROR="" ;;
esac

geo_candidates() {
	# $1 = jsDelivr 路径, $2 = raw.githubusercontent 路径
	[ -n "$GEO_MIRROR" ] && printf '%s\n' "${GEO_MIRROR%/}/https://fastly.jsdelivr.net/gh/$1"
	printf '%s\n' \
		"https://fastly.jsdelivr.net/gh/$1" \
		"https://gcore.jsdelivr.net/gh/$1" \
		"https://gh.acg2.mom/https://raw.githubusercontent.com/$2" \
		"https://ghfast.top/https://raw.githubusercontent.com/$2" \
		"https://gh-proxy.com/https://raw.githubusercontent.com/$2" \
		"https://cdn.jsdelivr.net/gh/$1"
}

download() {
	local js="$1" raw="$2" tmp="$3" url
	for url in $(geo_candidates "$js" "$raw"); do
		say "[geo] fetching $url"
		if curl -fsSL --connect-timeout 10 -m 90 -o "$tmp" "$url" 2>>"$LOG" && [ -s "$tmp" ]; then
			return 0
		fi
		rm -f "$tmp"
	done
	rm -f "$tmp"
	return 1
}

# `rule-set match` fully parses the binary set; an HTML error page or a
# truncated download fails here instead of at the next core start.
validate() {
	# Without sing-box there is no way to verify a binary rule-set. Installing
	# an unverified file would leave the core with a corrupt rule-set that
	# only fails at the next start, so the update is refused instead.
	if [ ! -x "$SB" ]; then
		echo "[geo] sing-box is not installed; refusing to install unverified rule-sets" >&2
		return 1
	fi
	"$SB" rule-set match -f binary "$1" 192.0.2.1 >/dev/null 2>&1
}

install_set() {
	local name="$1" js="$2" raw="$3"
	local tmp="$DEST_DIR/.$name.srs.$$"
	local dest="$DEST_DIR/$name.srs"
	download "$js" "$raw" "$tmp" || fail "download failed: $name (all mirrors)"
	validate "$tmp" || {
		rm -f "$tmp"
		fail "invalid rule-set: $name"
	}
	sync
	if ! mv -f "$tmp" "$dest"; then
		rm -f "$tmp"
		fail "cannot replace $dest"
	fi
	chmod 0644 "$dest" 2>/dev/null
	say "[geo] installed $dest ($(wc -c < "$dest") bytes)"
}

install_set geoip-cn "$GEOIP_JS" "$GEOIP_RAW"
install_set geosite-cn "$GEOSITE_JS" "$GEOSITE_RAW"

echo done > "$STATE"
say "[geo] done"
exit 0
