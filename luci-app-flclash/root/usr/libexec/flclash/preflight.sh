#!/bin/sh
# Compatibility shim (1.9.0+): device preflight is implemented in Rust.
exec /usr/bin/flclash-api --rules preflight
