#!/bin/sh
# FlClash deployment dead-man switch (auto-rollback watchdog).
#
# Purpose: when a new ruleset / service reload is pushed to a live router,
# start this watchdog FIRST. It waits TIMEOUT seconds for a confirmation
# marker (/tmp/flclash_verify_ok). If the operator's SSH session dies before
# writing that marker, the watchdog restores the pre-change state so the box
# never stays unreachable.
#
# Usage:
#   deploy-watchdog.sh --arm [--timeout 120] [--backup DIR] [--mode MODE]
#   deploy-watchdog.sh --ok          # verification passed: cancel rollback
#   deploy-watchdog.sh --status
#
# SAFETY INVARIANTS (never violated):
#   * no `nft flush ruleset`, no `ip rule flush`, no full network restart;
#   * only the plugin-owned inet flclash table and its fwmark rules are touched;
#   * LAN / br-lan, firewall default zones and dropbear/SSH are never changed;
#   * rollback is精准 by table name and fwmark value.

MARK=/tmp/flclash_verify_ok
ARM=/tmp/flclash_watchdog.arm
LOG=/tmp/flclash_watchdog.log
RULES=/usr/libexec/flclash/proxy-rules.sh
TABLE=flclash
FWMARK=0x162
TIMEOUT=120
BACKUP=""
MODE=""

log() { echo "$(date '+%F %T') $*" >> "$LOG" 2>/dev/null; logger -t flclash-wd "$*" 2>/dev/null; }

# Remove ONLY plugin-owned forwarding artifacts. Never flush the whole ruleset.
rollback() {
	log "ROLLBACK triggered (no confirmation within ${TIMEOUT}s)"
	# 1) Stop the core so it cannot re-create TUN/policy artefacts.
	/usr/libexec/flclash/service-core stop >/dev/null 2>&1
	/etc/init.d/flclash stop >/dev/null 2>&1
	# 2) Remove the plugin's own nft table and fwmark policy routes precisely.
	nft delete table inet "$TABLE" 2>/dev/null
	local n=0
	while ip rule del fwmark "$FWMARK" table 100 2>/dev/null; do
		n=$((n + 1)); [ "$n" -ge 32 ] && break
	done
	n=0
	while ip -6 rule del fwmark "$FWMARK" table 100 2>/dev/null; do
		n=$((n + 1)); [ "$n" -ge 32 ] && break
	done
	ip route del local default dev lo table 100 2>/dev/null
	ip -6 route del local default dev lo table 100 2>/dev/null
	# 3) Restore dnsmasq DNS hand-off (plugin-owned conf + UCI keys).
	if [ -x "$RULES" ]; then
		"$RULES" stop >/dev/null 2>&1
	fi
	# 4) Restore the pre-change proxy wish if one was supplied.
	if [ -n "$MODE" ] && [ -x "$RULES" ]; then
		uci -q set flclash.proxy.mode="$MODE" 2>/dev/null
		uci -q commit flclash 2>/dev/null
	fi
	# 5) If this deployment replaced files, restore every one of them from the
	#    backup snapshot. The manifest lists target paths; each has a matching
	#    flat/mirrored copy under $BACKUP (see deploy script). This covers a
	#    binary/frontend hot-swap that broke the API or the LuCI page.
	if [ -n "$BACKUP" ] && [ -f "$BACKUP/restore.list" ]; then
		log "ROLLBACK: restoring replaced files from $BACKUP"
		while IFS='|' read -r src dst; do
			[ -n "$src" ] && [ -n "$dst" ] || continue
			# Only restore into paths this plugin owns. The manifest is a
			# file in a backup directory, and the rollback runs as root:
			# an unrestricted destination would turn a tampered manifest
			# into an arbitrary file overwrite.
			case "$dst" in
				*..*) log "  SKIPPED $dst (invalid destination path)"; continue ;;
				/usr/bin/*|/usr/libexec/flclash/*|/usr/share/rpcd/*|/www/flclash/*|/etc/init.d/flclash|/etc/config/flclash) ;;
				*) log "  SKIPPED $dst (outside the plugin-owned paths)"; continue ;;
			esac
			case "$src" in
				/*|*..*) log "  SKIPPED $src (invalid backup path)"; continue ;;
			esac
			if [ -f "$BACKUP/$src" ]; then
				cp -a "$BACKUP/$src" "$dst" 2>/dev/null
				log "  restored $dst <= $src"
			fi
		done < "$BACKUP/restore.list"
		# Restart the API with the restored binary.
		/usr/libexec/flclash/service-core restart >/dev/null 2>&1
		/etc/init.d/flclash reload >/dev/null 2>&1
	fi
	# 6) Rebuild fw4 from its (untouched) config so WAN guard/SSH stay intact.
	if command -v fw4 >/dev/null 2>&1 && [ -f /var/run/fw4.state ]; then
		fw4 reload >/dev/null 2>&1
	fi
	log "ROLLBACK complete: flclash table removed, policy routes cleared, files restored, firewall reloaded"
	rm -f "$ARM"
	exit 0
}

arm() {
	while [ $# -gt 0 ]; do
		case "$1" in
			--timeout) TIMEOUT="$2"; shift 2 ;;
			--backup) BACKUP="$2"; shift 2 ;;
			--mode) MODE="$2"; shift 2 ;;
			*) shift ;;
		esac
	done
	case "$TIMEOUT" in ''|*[!0-9]*) TIMEOUT=120 ;; esac
	[ "$TIMEOUT" -ge 30 ] 2>/dev/null || TIMEOUT=120
	[ "$TIMEOUT" -le 600 ] 2>/dev/null || TIMEOUT=600
	# The rollback parameters are stored in a world-writable directory
	# (/tmp), so they are validated by value, never sourced: `. "$ARM"`
	# would execute whatever a local user planted there as root.
	case "$BACKUP" in
		/*) ;;
		*) BACKUP="" ;;
	esac
	case "$MODE" in
		off|redirect|tproxy|tun) ;;
		*) MODE="" ;;
	esac
	rm -f "$MARK"
	# Persist the rollback parameters so a detached watchdog can read them.
	{
		printf 'TIMEOUT=%s\n' "$TIMEOUT"
		printf 'BACKUP=%s\n' "$BACKUP"
		printf 'MODE=%s\n' "$MODE"
	} > "$ARM"
	chmod 600 "$ARM" 2>/dev/null
	log "ARMED: timeout=${TIMEOUT}s backup=${BACKUP:-none} mode=${MODE:-unchanged}"
	(
		sleep "$TIMEOUT"
		if [ -f "$MARK" ]; then
			log "CONFIRMED: verification marker present, no rollback"
		else
			# Re-read the parameters in case of a re-arm. Parse them field by
			# field with a strict whitelist — sourcing the file would run
			# attacker-controlled code as root.
			if [ -f "$ARM" ]; then
				read_arm_value() {
					sed -n "s/^$1=\\(.*\\)\$/\\1/p" "$ARM" 2>/dev/null | head -n1
				}
				ARM_TIMEOUT=$(read_arm_value TIMEOUT)
				ARM_BACKUP=$(read_arm_value BACKUP)
				ARM_MODE=$(read_arm_value MODE)
				case "$ARM_TIMEOUT" in ''|*[!0-9]*) ARM_TIMEOUT="$TIMEOUT" ;; esac
				[ "$ARM_TIMEOUT" -ge 30 ] 2>/dev/null || ARM_TIMEOUT="$TIMEOUT"
				[ "$ARM_TIMEOUT" -le 600 ] 2>/dev/null || ARM_TIMEOUT="$TIMEOUT"
				case "$ARM_BACKUP" in
					/*) BACKUP="$ARM_BACKUP" ;;
					*) BACKUP="" ;;
				esac
				case "$ARM_MODE" in
					off|redirect|tproxy|tun) MODE="$ARM_MODE" ;;
					*) MODE="" ;;
				esac
				TIMEOUT="$ARM_TIMEOUT"
			fi
			rollback
		fi
	) >/dev/null 2>&1 &
	log "watchdog pid=$!"
}

case "$1" in
	--arm) shift; arm "$@" ;;
	--ok)  touch "$MARK"; log "verification OK marker written";;
	--status)
		if [ -f "$ARM" ]; then echo "ARMED"; else echo "DISARMED"; fi
		if [ -f "$MARK" ]; then echo "CONFIRMED"; fi
		;;
	*) echo "usage: $0 --arm [--timeout N] [--backup DIR] [--mode MODE] | --ok | --status"; exit 1 ;;
esac
