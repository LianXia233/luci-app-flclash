#!/bin/sh
# Regression entry point for the DNS hand-off.
#
# Until 1.8.9 the state machine lived in proxy-rules.sh and this script parsed
# its functions out and mocked uci/netstat. Since 1.9.0 the hand-off, the
# dnsmasq drop-in and the failover guard are Rust code, so the same scenarios
# are exercised by the crate's unit tests:
#
#   rules::dnsmasq_conf_puts_guard_first_and_native_after
#   rules::native_server_parser_keeps_only_ip_upstreams
#   dnsguard::falls_back_when_core_is_dead
#   dnsguard::uses_core_first_when_alive
#   dnsguard::servfail_keeps_id_and_question
#
# Keeping this filename means existing local checklists keep working.
set -eu
cd "$(dirname "$0")/../flclash-api"
cargo test --locked --color=never rules::tests::
cargo test --locked --color=never dnsguard::tests::
