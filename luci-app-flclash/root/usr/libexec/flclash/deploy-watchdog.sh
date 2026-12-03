#!/bin/sh
# Compatibility shim (1.9.0+): dead-man rollback watchdog is implemented in Rust.
exec /usr/bin/flclash-api --rules deploy-watchdog "$@"
