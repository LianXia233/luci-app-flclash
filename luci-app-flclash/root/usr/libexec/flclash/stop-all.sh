#!/bin/sh
# Compatibility shim (1.9.0+): full-stack stop is implemented in Rust.
exec /usr/bin/flclash-api --rules stop-all
