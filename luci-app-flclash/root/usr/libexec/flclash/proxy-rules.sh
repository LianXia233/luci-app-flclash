#!/bin/sh
# Compatibility shim (1.9.0+). The transparent-proxy state machine, DNS
# hand-off and cleanup now live in the Rust backend; this path only forwards
# so init.d / rpcd / LuCI references keep working during upgrades.
exec /usr/bin/flclash-api --rules "$@"
