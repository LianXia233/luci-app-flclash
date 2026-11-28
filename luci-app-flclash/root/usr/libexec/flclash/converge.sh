#!/bin/sh
# Converge the transparent proxy every 60 s.
#
# This replaces the old watchdog.sh polling loop: procd already supervises the
# real processes, so this instance only re-runs the state machine, which is
# idempotent and cheap. It never starts the core by itself.

RULES=/usr/libexec/flclash/proxy-rules.sh

[ -x "$RULES" ] || exit 0

while :; do
	"$RULES" sync >/dev/null 2>&1
	sleep 60
done
