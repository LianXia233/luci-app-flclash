#!/bin/sh
# Regression test for the flclash DNS hand-off (dns_save / dns_on / dns_off).
# Mocks uci + netstat so the state machine can be exercised without a router.
SRC=$(dirname "$0")/../luci-app-flclash/root/usr/libexec/flclash/proxy-rules.sh
WORK=$(mktemp -d); ROOT=$WORK/uci; mkdir -p "$ROOT" "$WORK/conf"
DNSMASQ_CONF_DIR=$WORK/conf; DNSCONF=$WORK/conf/flclash-dns.conf
export DNS_PORT=1053
LISTEN=""; RESTARTS=0; PREPARE_CHANGED=0

uci() { [ "$1" = "-q" ] && shift
  local cmd=$1; shift; local k v f
  case $cmd in
    get) f="$ROOT/$1"; [ -f "$f" ] && tr '\n' ' ' < "$f" | sed 's/ *$//'; return 0 ;;
    set) k=${1%%=*}; v=${1#*=}; printf '%s' "$v" > "$ROOT/$k" ;;
    delete) rm -f "$ROOT/$1" ;;
    add_list) k=${1%%=*}; v=${1#*=}; f="$ROOT/$k"
      grep -qxF "$v" "$f" 2>/dev/null || echo "$v" >> "$f" ;;
    del_list) k=${1%%=*}; v=${1#*=}; f="$ROOT/$k"
      [ -f "$f" ] && { grep -vxF "$v" "$f" > "$f.t"; mv "$f.t" "$f"; [ -s "$f" ] || rm -f "$f"; } ;;
    show|commit) : ;;
  esac; }
netstat() { for p in $LISTEN; do echo "udp        0      0 127.0.0.1:$p          0.0.0.0:*"; done; return 0; }
logger() { :; }
core_dns_port() { echo 1053; }
acl_mode() { echo all; }
proxy_ipv6() { echo proxy; }
prepare_config() { PREPARE_CHANGED=0; }
core_restart() { return 0; }
wait_core() { return 0; }

sed -n '/^# Is something actually listening/,/^# --- leftovers/p' "$SRC" | sed '$d' > "$WORK/funcs.sh"
. "$WORK/funcs.sh"
dnsmasq_restart_robust() { RESTARTS=$((RESTARTS+1)); return 0; }

pass=0; fail=0
chk() { if [ "$2" = "$3" ]; then pass=$((pass+1)); printf '  ok   %s\n' "$1"
        else fail=$((fail+1)); printf '  FAIL %s\n       期望[%s] 实际[%s]\n' "$1" "$3" "$2"; fi; }
reset() { rm -f "$ROOT"/* 2>/dev/null; rm -f "$DNSCONF"; }

echo "== 1. 上游残留别的插件的死端口 127.0.0.1#5333 =="
reset; echo '127.0.0.1#5333' > "$ROOT/dhcp.@dnsmasq[0].server"; echo 0 > "$ROOT/dhcp.@dnsmasq[0].noresolv"
LISTEN=1053
dns_on; chk "dns_on 成功" "$?" "0"
chk "上游切到内核 1053" "$(uci get dhcp.@dnsmasq[0].server)" "127.0.0.1#1053"
chk "noresolv=1" "$(uci get dhcp.@dnsmasq[0].noresolv)" "1"
chk "死端口 5333 未被存为原生上游" "$(uci get flclash.proxy.saved_server)" ""
dns_off
chk "还原后不回退到死端口" "$(uci get dhcp.@dnsmasq[0].server)" ""
chk "还原后 noresolv=0" "$(uci get dhcp.@dnsmasq[0].noresolv)" "0"

echo "== 2. 内核根本没监听 1053 =="
reset; echo '223.5.5.5' > "$ROOT/dhcp.@dnsmasq[0].server"; echo 0 > "$ROOT/dhcp.@dnsmasq[0].noresolv"
LISTEN=""
dns_on; chk "dns_on 返回 1(拒绝接管)" "$?" "1"
chk "原生上游未被动" "$(uci get dhcp.@dnsmasq[0].server)" "223.5.5.5"
chk "noresolv 未置 1" "$(uci get dhcp.@dnsmasq[0].noresolv)" "0"
chk "未写 conf 文件" "$([ -e "$DNSCONF" ] && echo yes || echo no)" "no"

echo "== 3. 正常往返(原生双上游) =="
reset; printf '223.5.5.5\n119.29.29.29\n' > "$ROOT/dhcp.@dnsmasq[0].server"; echo 0 > "$ROOT/dhcp.@dnsmasq[0].noresolv"
LISTEN=1053
dns_on; chk "dns_on 成功" "$?" "0"
chk "记下原生双上游" "$(uci get flclash.proxy.saved_server)" "223.5.5.5 119.29.29.29"
dns_off
chk "还原原生双上游" "$(uci get dhcp.@dnsmasq[0].server)" "223.5.5.5 119.29.29.29"
chk "noresolv 还原 0" "$(uci get dhcp.@dnsmasq[0].noresolv)" "0"
chk "conf 已清除" "$([ -e "$DNSCONF" ] && echo yes || echo no)" "no"
chk "dns_saved 标记已清" "$(uci get flclash.proxy.dns_saved)" ""

echo "== 4. 活的本地解析器必须保留(AdGuard/unbound) =="
reset; printf '223.5.5.5\n127.0.0.1#5335\n' > "$ROOT/dhcp.@dnsmasq[0].server"; echo 0 > "$ROOT/dhcp.@dnsmasq[0].noresolv"
LISTEN="1053 5335"
dns_on >/dev/null
chk "活的 5335 被保存" "$(uci get flclash.proxy.saved_server)" "223.5.5.5 127.0.0.1#5335"
dns_off
chk "还原时活的 5335 回来了" "$(uci get dhcp.@dnsmasq[0].server)" "223.5.5.5 127.0.0.1#5335"

echo "== 5. 幂等 =="
reset; echo 223.5.5.5 > "$ROOT/dhcp.@dnsmasq[0].server"; echo 0 > "$ROOT/dhcp.@dnsmasq[0].noresolv"
LISTEN=1053; dns_on >/dev/null
RESTARTS=0; dns_on >/dev/null; dns_on >/dev/null
chk "重复 dns_on 不重启 dnsmasq" "$RESTARTS" "0"

rm -rf "$WORK"
printf '\n结果: %d 通过, %d 失败\n' "$pass" "$fail"
[ "$fail" = "0" ]
