#!/bin/sh
# Compatibility shim (1.9.0+): geo rule-set updater is implemented in Rust.
exec /usr/bin/flclash-api --geo-update "$@"
