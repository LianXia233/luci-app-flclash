#!/bin/sh
# FlClash environment preflight.
#
# The Rust preflight validates the *configuration*; this script validates the
# *device*. It never blocks a working setup: it records capabilities in
# /var/run/flclash/preflight.env (read by proxy-rules.sh and the LuCI status
# page) and lets the caller degrade a mode that cannot work on this kernel.
#
# Exit code is always 0 unless /var/run/flclash itself is unusable.

RUN_DIR=/var/run/flclash
OUT=$RUN_DIR/preflight.env
LOG_TAG=flclash-preflight

mkdir -p "$RUN_DIR" 2>/dev/null || exit 1
chmod 0700 "$RUN_DIR" 2>/dev/null

have_module() {
	# Built-in (y) modules have no /proc/modules entry but do have a sysfs dir.
	[ -d "/sys/module/$1" ] && return 0
	grep -q "^$1 " /proc/modules 2>/dev/null && return 0
	return 1
}

probe_module() {
	local name="$1"
	have_module "$name" && { echo 1; return; }
	if command -v modprobe >/dev/null 2>&1; then
		modprobe "$name" >/dev/null 2>&1
		have_module "$name" && { logger -t "$LOG_TAG" "loaded module $name"; echo 1; return; }
	fi
	logger -t "$LOG_TAG" "module $name unavailable"
	echo 0
}

kmod_nat=$(probe_module nft_nat)
kmod_tproxy=$(probe_module nft_tproxy)
kmod_tun=$(probe_module tun)

tun_dev=0
[ -c /dev/net/tun ] && tun_dev=1

ipv6_disabled=$(cat /proc/sys/net/ipv6/conf/all/disable_ipv6 2>/dev/null)
case "$ipv6_disabled" in 1) ipv6_disabled=1 ;; *) ipv6_disabled=0 ;; esac

fw4=0
{ [ -x /sbin/fw4 ] || [ -x /usr/sbin/fw4 ] || command -v fw4 >/dev/null 2>&1; } && fw4=1

ca=0
for f in /etc/ssl/certs/ca-certificates.crt /etc/ssl/cert.pem; do
	[ -s "$f" ] && ca=1 && break
done

# TLS handshakes fail with "certificate is not yet valid" on a clock stuck at
# 1970; warn early instead of letting every download time out.
year=$(date +%Y 2>/dev/null)
case "$year" in
	''|*[!0-9]*) clock_ok=0 ;;
	*) [ "$year" -ge 2024 ] && clock_ok=1 || clock_ok=0 ;;
esac

mem_total=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null)
[ -n "$mem_total" ] || mem_total=0
flash_free=$(df -k /overlay 2>/dev/null | awk 'NR==2 {print $4}')
[ -n "$flash_free" ] || flash_free=$(df -k / 2>/dev/null | awk 'NR==2 {print $4}')
[ -n "$flash_free" ] || flash_free=0

dnsmasq=0
[ -x /etc/init.d/dnsmasq ] && dnsmasq=1

nft=0
command -v nft >/dev/null 2>&1 && nft=1

tmpfs_ok=0
df -k /var/run 2>/dev/null | awk 'NR==2 {exit !($1 == "tmpfs")}' && tmpfs_ok=1

{
	echo "KMOD_NFT_NAT=$kmod_nat"
	echo "KMOD_NFT_TPROXY=$kmod_tproxy"
	echo "KMOD_TUN=$kmod_tun"
	echo "TUN_DEV=$tun_dev"
	echo "IPV6_DISABLED=$ipv6_disabled"
	echo "FW4=$fw4"
	echo "NFT=$nft"
	echo "CA=$ca"
	echo "CLOCK_OK=$clock_ok"
	echo "MEM_TOTAL_KB=$mem_total"
	echo "FLASH_FREE_KB=$flash_free"
	echo "DNSMASQ=$dnsmasq"
	echo "TMPFS=$tmpfs_ok"
	echo "UPDATED_AT=$(date +%s 2>/dev/null)"
} > "$OUT.tmp.$$" 2>/dev/null
# Atomic: a reader must never see a half-written preflight report.
mv -f "$OUT.tmp.$$" "$OUT" 2>/dev/null || rm -f "$OUT.tmp.$$" 2>/dev/null
chmod 0600 "$OUT" 2>/dev/null

# Human-readable warnings (grep-able by support threads).
[ "$kmod_nat" = "1" ] || logger -t "$LOG_TAG" "缺少内核模块 kmod-nft-nat：REDIRECT 模式不可用"
[ "$kmod_tproxy" = "1" ] || logger -t "$LOG_TAG" "缺少内核模块 kmod-nft-tproxy：TPROXY 模式不可用"
[ "$tun_dev" = "1" ] || logger -t "$LOG_TAG" "缺少 /dev/net/tun：TUN 模式不可用"
[ "$ipv6_disabled" = "1" ] && logger -t "$LOG_TAG" "设备已禁用 IPv6：内核将以 IPv4-only 运行"
[ "$ca" = "1" ] || logger -t "$LOG_TAG" "未找到 CA 证书包：内核在线更新/Geo 下载可能因 TLS 校验失败"
[ "$clock_ok" = "1" ] || logger -t "$LOG_TAG" "系统时间未同步：TLS 下载可能失败，请等待 NTP"
[ "$flash_free" -ge 4096 ] 2>/dev/null || logger -t "$LOG_TAG" "overlay 剩余空间 ${flash_free}KB，低于 4MB"

exit 0
