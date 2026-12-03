#!/bin/sh
# Compatibility shim (1.9.0+): runtime preparation is implemented in Rust.
exec /usr/bin/flclash-api --rules runtime-init
