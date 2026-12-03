#!/bin/sh
# Compatibility shim (1.9.0+): Clash YAML → sing-box JSON conversion is native.
exec /usr/bin/flclash-api --singbox-convert "$@"
