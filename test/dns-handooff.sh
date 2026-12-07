#!/bin/sh
# Regression entry point for the DNS hand-off.
#
# Until 1.8.9 the state machine lived in proxy-rules.sh and this script parsed
# its functions out and mocked uci/netstat. Since 1.9.0 the hand-off and the
# dnsmasq drop-in are Rust code; since 2.2 the whole DNS path is the native
# dnsengine module. The same scenarios are exercised by unit tests:
#
#   rules::dnsmasq_conf_puts_guard_first_and_native_after
#   rules::native_server_parser_keeps_only_ip_upstreams
#   dnsengine::wire::servfail/reply tests
#   dnsengine::cache::fresh_stale_and_expired_windows
#   dnsengine::matcher::tests
#
# Keeping this filename means existing local checklists keep working.
set -eu
cd "$(dirname "$0")/../flclash-api"
cargo test --locked --color=never rules::tests::
cargo test --locked --color=never dnsengine::
