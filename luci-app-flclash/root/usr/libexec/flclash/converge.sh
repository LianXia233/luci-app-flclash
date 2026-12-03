#!/bin/sh
# Compatibility shim (1.9.0+): convergence loop is implemented in Rust.
exec /usr/bin/flclash-api --rules converge
