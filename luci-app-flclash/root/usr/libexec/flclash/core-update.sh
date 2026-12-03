#!/bin/sh
# Compatibility shim (1.9.0+): core updater is implemented in Rust.
exec /usr/bin/flclash-api --core-update "$@"
